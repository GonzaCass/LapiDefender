# LapiDefender

<p align="center">
  <img src="docs/icon.png" alt="Ícono de LapiDefender" width="88" />
</p>

<p align="center">
  <a href="README.md">English</a> · <strong>Español</strong>
</p>

**LapiDefender** es un limpiador de malware para Windows escrito en **Rust**, con interfaz retro de 8 bits. Está pensado sobre todo para la trampa **ClickFix**. En esa trampa, una página falsa (captcha, «verificá que sos humano», error de Chrome) te pide apretar <kbd>Win</kbd> + <kbd>R</kbd>, pegar un comando y darle Enter. Ese comando baja un programa que roba contraseñas, cookies y sesiones abiertas.

![LapiDefender](docs/screenshot.png)

## Funciones

- **Análisis rápido, de discos completos o de una carpeta:**
  - El análisis rápido revisa Descargas, Escritorio, las carpetas de inicio, AppData, ProgramData, Temp y los ejecutables de los programas abiertos.
  - También podés analizar todas las unidades fijas, o un archivo o carpeta puntual, como un pendrive.
- **Arrastrar o clic derecho:** soltá archivos o carpetas en la ventana, o hacé clic derecho → **Analizar con LapiDefender** (en Windows 11, dentro de «Mostrar más opciones»).
- **Ficha del archivo con VirusTotal:** al analizar un solo archivo se muestra su huella SHA-256, si tiene firma digital y un acceso a su informe en VirusTotal. Con tu clave de API gratuita, el resultado aparece dentro de la app. Solo se envía la huella, nunca el archivo.
- **Resumen antes de mover nada:** cada hallazgo muestra qué es, dónde está y por qué se marcó. Solo se aíslan los archivos que confirmás.
- **Cuarentena reversible:** los archivos se guardan como datos inertes en `%LOCALAPPDATA%\LapiDefender\Quarantine` y se pueden restaurar a su lugar.
- **Revisión de Win+R y del sistema (solo lectura):**
  - Revisa el historial de Win+R, las entradas Run y RunOnce, la carpeta Inicio, los servicios, las tareas programadas, los arranques ocultos (Winlogon, depuradores y WMI), las políticas forzadas de Chrome, Edge y Brave, y los eventos de Defender y de PowerShell.
  - Avisa si Defender está apagado o tiene exclusiones, y si el archivo `hosts` bloquea sitios de seguridad.
  - Marca comandos codificados, descargas que se ejecutan en el acto, intérpretes ocultos y scripts en carpetas temporales.
- **Antes y después:**
  - Guarda una foto del sistema la primera vez que lo abrís, y podés sacar más. Al comparar muestra qué se agregó, qué cambió y qué desapareció.
  - Compara programas de inicio, tareas, servicios, controladores, programas instalados, extensiones y políticas de Chrome, Edge y Brave, proxy, DNS, `hosts` y la protección de Windows.
  - La foto es solo texto y queda en `%LOCALAPPDATA%\LapiDefender\Snapshots`. Si la PC ya estaba infectada al sacarla, eso no aparece como cambio.
- **Memoria y controladores:**
  - Muestra regiones privadas de código en procesos accesibles, controladores registrados en ubicaciones de usuario y eventos de integridad de código.
  - Los avisos que también aparecen en aplicaciones legítimas quedan agrupados aparte.
- **Reparaciones con respaldo:**
  - Quita páginas de inicio, buscadores, proxy y extensiones forzadas de Chrome, Edge y Brave.
  - Desactiva las entradas de inicio, las tareas y los servicios que ejecutan un archivo en cuarentena o un comando sospechoso, y restaura el arranque normal del escritorio de Windows.
  - Cada cambio pide confirmación, guarda un respaldo y se puede deshacer. Los de todo el equipo requieren permisos de administrador.
- **Recuperación:**
  - Desde un Windows de confianza, revisa otra instalación ya montada (controladores, Temp y la sección SYSTEM del registro) o una partición EFI.
  - El volumen del Windows activo queda protegido.
- **Guía «¿Me robaron?»:**
  - Trae los pasos para hacer desde otro dispositivo: cambiar la contraseña del mail, cerrar todas las sesiones, activar la verificación en dos pasos y avisar al banco.
  - Incluye accesos directos a las páginas de sesiones de Google, Microsoft, Instagram, Facebook, Steam y Discord.
- **Definiciones automáticas:**
  - Al abrir, consulta el catálogo SHA-256 de ESET Research y conserva la última copia válida. Si no hay conexión, analiza con la base incluida.
  - En **Ajustes** podés sumar firmas `.hsb` y reglas YARA propias.
- **Actualizaciones automáticas:** busca versiones nuevas en GitHub Releases al abrir y, con un clic, instala la actualización y se vuelve a abrir solo.

![Antes y después: qué cambió en el sistema](docs/screenshot-changes.png)

![Guía «¿Me robaron?»](docs/screenshot-guide.png)

## Cobertura

- **Base inicial:** 5.026 huellas SHA-256 y dos reglas YARA.
- **Familias incluidas:** Lumma, RedLine, StealC, Emotet y RansomHub, además de indicadores de BlackLotus y de una campaña ClickFix con una extensión falsa de navegador. Fuentes: [ESET Research](https://github.com/eset/malware-ioc) y [Microsoft Threat Intelligence](https://www.microsoft.com/en-us/security/blog/2026/12/08/clickfix-campaign-targets-crypto-users-with-ai-coding-agent/).
- **Reglas YARA:** las aplica el motor de código abierto [Boreal](https://github.com/vthib/boreal).
- **Heurísticas propias:** marcan ejecutables y scripts sospechosos. Lo que no es una coincidencia exacta queda «para revisar», no se aísla automáticamente y nunca se marca solo por heurística a un ejecutable con firma digital válida.

LapiDefender **no reemplaza a un antivirus residente**: dejá activado Microsoft Defender.

## Descargar

Descargá desde [Releases](https://github.com/GonzaCass/LapiDefender/releases/latest):

- `LapiDefender-Setup-1.6.0.exe`: se instala para tu usuario en `%LOCALAPPDATA%\Programs\LapiDefender` y se desinstala desde Configuración de Windows.
- `LapiDefender-1.6.0-portable-windows-x64.exe`: no requiere instalación.

**Requisitos:** Windows 10 / 11 (x64) con WebView2, que ya viene instalado en Windows.

**Permisos de administrador:**
- Al abrirlo, LapiDefender pide permisos de administrador con el aviso de Windows, para revisar carpetas del sistema, tareas de todos los usuarios y eventos de seguridad.
- Si cancelás el aviso, sigue como usuario estándar.
- El pedido se puede desactivar en **Ajustes**.

## Línea de comandos

Con la salida redirigida, el ejecutable funciona como herramienta de consola: no modifica el sistema ni pide permisos.

```powershell
LapiDefender.exe analizar [ruta]      # JSON con los hallazgos
LapiDefender.exe analizar --completo  # discos fijos
LapiDefender.exe diagnostico --json   # revisión del sistema
LapiDefender.exe reparaciones         # qué se puede reparar, sin cambiar nada
LapiDefender.exe foto                 # guarda cómo está el sistema ahora
LapiDefender.exe cambios              # compara el sistema con la última foto
LapiDefender.exe integridad           # memoria, controladores y eventos de integridad
LapiDefender.exe recuperacion E:\     # otra instalación de Windows ya montada
LapiDefender.exe recuperacion-efi S:\ # una partición EFI ya montada
```

## Compilar

```powershell
cargo test --release --locked
cargo build --release --locked
& "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe" installer\lapidefender.iss
```

La interfaz está hecha con React y Tailwind en `web/`. El resultado ya viene en `ui/app`, así que Node solo hace falta para cambiarla: `npm install` y `npm run build` dentro de `web/`, y después `cargo build`.

El ejecutable queda en `target/release/LapiDefender.exe`.

## Licencias

- **LapiDefender:** [MIT](LICENSE).
- **Firmas de ESET Research:** licencia BSD ([assets/signatures/LICENSE-ESET.txt](assets/signatures/LICENSE-ESET.txt)).
- **Componentes de terceros:** [Boreal](assets/LICENSE-BOREAL.txt), [Notatin](assets/LICENSE-NOTATIN.txt) y [ureq](assets/LICENSE-UREQ.txt).
