# LapiDefender

Limpiador de malware portable para Windows, con interfaz retro de 8 bits. Está pensado sobre todo para la trampa **ClickFix**: una página falsa (captcha, «verificá que sos humano», error de Chrome) te pide apretar <kbd>Win</kbd> + <kbd>R</kbd>, pegar un comando y darle Enter. Ese comando baja un programa que roba contraseñas, cookies y sesiones abiertas.

## Qué hace

- **Análisis rápido:** revisa Descargas, Escritorio, las carpetas de inicio, AppData, ProgramData, Temp y los ejecutables de los programas abiertos. Tarda un par de minutos.
- **Discos completos** o **una carpeta o archivo** puntual, por ejemplo un pendrive.
- **Resumen antes de mover nada:** cada hallazgo muestra qué es, dónde está y por qué se marcó. Solo se aíslan los archivos que confirmás.
- **Cuarentena reversible:** los archivos se guardan como datos inertes en `%LOCALAPPDATA%\LapiDefender\Quarantine` y se pueden restaurar.
- **Revisión de Win+R y del sistema (solo lectura):**
  - el historial de Win+R;
  - las entradas Run y RunOnce;
  - las tareas programadas;
  - las políticas forzadas de Chrome, Edge y Brave;
  - los eventos de Defender y de PowerShell.

  Marca comandos codificados, descargas que se ejecutan en el acto, intérpretes ocultos y scripts en carpetas temporales.
- **Guía «¿Me robaron?»:** los pasos para hacer desde otro dispositivo, con accesos directos a las páginas de sesiones de cada servicio. Por ejemplo: cambiar la contraseña del mail, cerrar todas las sesiones, activar la verificación en dos pasos y avisar al banco.
- **Actualizaciones automáticas** desde GitHub Releases.

## Cobertura

La base incluye **1.351 huellas SHA-256** de malware conocido publicadas por [ESET Research](https://github.com/eset/malware-ioc), con licencia BSD (archivo `assets/signatures/LICENSE-ESET.txt`). Incluye familias como Lumma, RedLine, StealC, Emotet y RansomHub.

Además del motor de firmas tiene heurísticas propias para ejecutables y scripts. Lo que no es una coincidencia exacta queda como «para revisar» y no se aísla automáticamente.

LapiDefender **no reemplaza a un antivirus residente**: dejá activado Microsoft Defender.

## Descargar

Desde [Releases](https://github.com/GonzaCass/LapiDefender/releases/latest):

- `LapiDefender-Setup-1.0.0.exe`: se instala para tu usuario en `%LOCALAPPDATA%\Programs\LapiDefender`, sin pedir administrador.
- `LapiDefender-1.0.0-portable-windows-x64.exe`: no requiere instalación.

Para revisar las carpetas del sistema, usá **Reiniciar como admin** desde la app.

## Línea de comandos

Con la salida redirigida, el ejecutable también funciona como herramienta de solo lectura:

~~~powershell
LapiDefender.exe analizar [ruta]      # JSON con los hallazgos
LapiDefender.exe analizar --completo  # discos fijos
LapiDefender.exe diagnostico --json   # revisión del sistema
~~~

## Compilar

~~~powershell
cargo test --release
cargo build --release
& "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe" installer\lapidefender.iss
~~~
