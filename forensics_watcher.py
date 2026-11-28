import os
import sys

import csv
import ctypes
import subprocess
import winreg
from datetime import datetime
from pathlib import Path

OUT = Path(__file__).with_name("forensic_report")
OUT.mkdir(exist_ok=True)
REPORT = None
CSV_REPORT = None

TERMS = (
    "executor", "injector", "inject", "loader", "mapper",
    "exploit", "bypass", "payload", "manualmap"
)

findings = []
scan_counts = {}
errors = []

def now():
    return datetime.now().strftime("%d/%m/%Y %H:%M:%S")

def log(text=""):
    print(text)
    if REPORT:
        with REPORT.open("a", encoding="utf-8", errors="replace") as f:
            f.write(text + "\n")

def suspicious(text):
    s = str(text).lower()
    return any(term in s for term in TERMS)

def add_finding(level, source, text):
    finding = (level, source, text)
    if finding not in findings:
        findings.append(finding)

def record_error(source, error):
    message = f"{source}: {error}"
    errors.append(message)
    log(f"  [ERROR] {message}")

def count_item(source):
    scan_counts[source] = scan_counts.get(source, 0) + 1

def reg_value(root, path, name):
    try:
        with winreg.OpenKey(root, path, 0, winreg.KEY_READ) as k:
            return winreg.QueryValueEx(k, name)[0]
    except OSError:
        return None

def scan_run():
    log("\n[REGISTRO] INICIO AUTOMÁTICO")
    keys = [
        (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run"),
        (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
        (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run"),
        (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
    ]
    for root, path in keys:
        try:
            with winreg.OpenKey(root, path, 0, winreg.KEY_READ) as k:
                for i in range(winreg.QueryInfoKey(k)[1]):
                    try:
                        name, value, _ = winreg.EnumValue(k, i)
                        count_item("Inicio automático")
                        log(f"  {name} = {value}")
                        if suspicious(f"{name} {value}"):
                            add_finding("MEDIO", "Inicio automático", f"Entrada con término sensible: {name}")
                    except OSError:
                        pass
        except OSError:
            pass

def scan_uninstall():
    log("\n[REGISTRO] PROGRAMAS INSTALADOS")
    keys = [
        (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Uninstall"),
        (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Uninstall"),
        (winreg.HKEY_LOCAL_MACHINE, r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
    ]
    for root, parent in keys:
        try:
            with winreg.OpenKey(root, parent, 0, winreg.KEY_READ) as k:
                for i in range(winreg.QueryInfoKey(k)[0]):
                    try:
                        child = winreg.EnumKey(k, i)
                        path = parent + "\\" + child
                        name = reg_value(root, path, "DisplayName")
                        location = reg_value(root, path, "InstallLocation")
                        if name:
                            count_item("Programas registrados")
                            log(f"  {name}" + (f" | {location}" if location else ""))
                            if suspicious(f"{name} {location}"):
                                add_finding("MEDIO", "Programas registrados", f"Nombre o ubicación con término sensible: {name}")
                    except OSError:
                        pass
        except OSError:
            pass

def scan_processes():
    log("\n[PROCESOS] PROCESOS ACTIVOS")
    try:
        r = subprocess.run(
            ["tasklist", "/FO", "CSV", "/NH"],
            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=10
        )
        for line in r.stdout.splitlines():
            row = next(csv.reader([line]), [])
            if len(row) >= 2:
                name, pid = row[0], row[1]
                count_item("Procesos activos")
                log(f"  {name} | PID {pid}")
                if suspicious(name):
                    add_finding("ALTO", "Procesos activos", f"Nombre con término sensible: {name} (PID {pid})")
    except (OSError, subprocess.SubprocessError) as e:
        record_error("Procesos activos", e)

def scan_userassist():
    log("\n[HISTORIAL] USERASSIST")
    base = r"Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist"
    count = 0
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, base, 0, winreg.KEY_READ) as root:
            for i in range(winreg.QueryInfoKey(root)[0]):
                try:
                    guid = winreg.EnumKey(root, i)
                    p = base + "\\" + guid + r"\Count"
                    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, p, 0, winreg.KEY_READ) as k:
                        for j in range(winreg.QueryInfoKey(k)[1]):
                            try:
                                name, data, _ = winreg.EnumValue(k, j)
                                import codecs
                                decoded = codecs.decode(name, "rot_13")
                                log(f"  {decoded} | {data}")
                                count += 1
                                count_item("UserAssist")
                                if suspicious(decoded):
                                    add_finding("MEDIO", "UserAssist", f"Rastro con término sensible: {decoded}")
                            except OSError as e:
                                record_error("UserAssist", e)
                except OSError:
                    pass
    except OSError:
        pass
    log(f"  Registros leídos: {count}")

def scan_prefetch():
    log("\n[HISTORIAL] PREFETCH")
    pf = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "Prefetch"
    try:
        files = sorted(pf.glob("*.pf"), key=lambda p: p.stat().st_mtime, reverse=True)
        for p in files:
            count_item("Prefetch")
            log(f"  {datetime.fromtimestamp(p.stat().st_mtime):%d/%m/%Y %H:%M:%S} | {p.name}")
            if suspicious(p.name):
                add_finding("MEDIO", "Prefetch", f"Nombre con término sensible: {p.name}")
    except OSError as e:
        record_error("Prefetch", e)

def is_admin():
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False

def verdict():
    log("\n" + "=" * 72)
    log("RESUMEN")
    log("=" * 72)

    for source, count in scan_counts.items():
        log(f"Elementos revisados — {source}: {count}")

    high = sum(1 for level, _, _ in findings if level == "ALTO")
    medium = sum(1 for level, _, _ in findings if level == "MEDIO")
    for level, source, text in findings:
        log(f"[{level}] [{source}] {text}")

    if high:
        result = "SOSPECHOSO"
        explanation = "Hay procesos activos cuyos nombres contienen términos heurísticos; comprueba su ruta y firma."
    elif medium >= 3:
        result = "REVISAR"
        explanation = "Hay varias coincidencias por nombre en registros o historial; revísalas individualmente."
    elif medium:
        result = "PROBABLEMENTE LEGÍTIMO, PERO REVISAR"
        explanation = "Hay pocas coincidencias por nombre; por sí solas no confirman una amenaza."
    else:
        result = "SIN INDICADORES SOSPECHOSOS"
        explanation = "No se encontraron coincidencias con los términos configurados en las fuentes disponibles."

    log(f"\nVEREDICTO: {result}")
    log(f"Motivo: {explanation}")
    log(f"Coincidencias: {len(findings)} (altas: {high}, medias: {medium})")
    log(f"Errores de lectura: {len(errors)}")
    log("\nNOTA: Este resultado no certifica que un archivo sea legítimo o malicioso.")
    log("Las coincidencias son heurísticas y pueden producir falsos positivos.")
    log("Verifica manualmente la ruta, firma digital y hash del archivo.")

    if CSV_REPORT:
        try:
            with CSV_REPORT.open("w", newline="", encoding="utf-8-sig") as f:
                writer = csv.writer(f)
                writer.writerow(("fecha", "nivel", "fuente", "detalle"))
                for level, source, text in findings:
                    writer.writerow((now(), level, source, text))
                for error in errors:
                    writer.writerow((now(), "ERROR", "Lectura", error))
        except OSError as e:
            log(f"No se pudo guardar el CSV: {e}")

def main():
    global REPORT, CSV_REPORT
    # Consola verde
    try:
        os.system("color 0A")
    except Exception:
        pass

    run_id = datetime.now().strftime("%Y%m%d_%H%M%S")
    REPORT = OUT / f"informe_{run_id}.txt"
    CSV_REPORT = OUT / f"coincidencias_{run_id}.csv"
    print(r"""
╔══════════════════════════════════════════════════════════════╗
║                         DAKOTA                               ║
║                 REVISOR FORENSE v4.0                         ║
╚══════════════════════════════════════════════════════════════╝
                         by Amsterdam
""")
    log(f"ANÁLISIS: {now()}")
    log(f"PERMISOS DE ADMINISTRADOR: {'SÍ' if is_admin() else 'NO'}")
    log("Modo: SOLO LECTURA")

    scan_run()
    scan_uninstall()
    scan_processes()
    scan_userassist()
    scan_prefetch()
    verdict()

    log(f"\nInforme guardado en: {REPORT}")
    log(f"Coincidencias CSV: {CSV_REPORT}")
    input("\nPulsa ENTER para cerrar...")

if __name__ == "__main__":
    main()
