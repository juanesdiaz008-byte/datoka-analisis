# Dakota — Revisor Forense

Herramienta local de solo lectura para revisar indicadores básicos de Windows.
La marca secundaria es **by Amsterdam**.

## Inicio

1. Ejecuta `Iniciar_Forensics_Watcher.bat`.
2. Elige si quieres iniciar con permisos de administrador. La elevación puede
   permitir leer más fuentes, pero no es necesaria para el análisis básico.

También puedes iniciar `forensics_watcher.py` con Python 3 en Windows.

## Fuentes examinadas

- Entradas de inicio `Run` y `RunOnce`.
- Programas registrados en Windows.
- Nombres de procesos activos.
- Historial UserAssist.
- Nombres y fechas de archivos Prefetch.

El análisis no modifica el registro, no inyecta código, no termina procesos,
no ejecuta los archivos encontrados y no envía datos por Internet.

## Informes y privacidad

Los informes se guardan localmente en `forensic_report/`, junto al programa.
Cada análisis crea:

- Un TXT con el detalle, el resumen por fuente, las coincidencias y errores.
- Un CSV de coincidencias y errores para facilitar su revisión.

Los informes pueden contener nombres de procesos y rastros de actividad del
equipo. **No los publiques ni los compartas sin revisarlos.** La carpeta está
excluida de Git mediante `.gitignore`.

## Limitaciones

Las coincidencias se basan en términos heurísticos y pueden ser falsos
positivos. Un nombre o un veredicto no demuestran que un archivo sea malicioso.
Verifica manualmente la ruta, la firma digital y el hash del archivo. Si una
fuente no está disponible por permisos o por la configuración del sistema, el
resultado puede estar incompleto.
