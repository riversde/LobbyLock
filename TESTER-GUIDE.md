# LobbyLock v0.2.10 (beta) — guía para probar / tester guide

**Español** · English below

## Qué es
LobbyLock mide tu ping real a cada datacenter de Call of Duty y bloquea los lejanos en el Firewall de
Windows, para que el matchmaking te ponga en servidores cercanos. No hay que tocar el router.

**Esto es una beta:** funciona y ya se probó en partidas reales, pero puede tener errores. Si algo raro
pasa, **Pausar 30 min** o **Filtro APAGADO** lo deja todo como antes al instante.

## Novedades en v0.2.10
- **Menos uso de GPU (issue #1):** la ventana ya no dibuja nada mientras está en la bandeja o minimizada, y con la
  ventana abierta ya no hay animaciones sin fin (radar, puntos que parpadean, anillo de la partida). Si en Windows
  tienes apagado "Efectos de animación", no hay animaciones.
- **Probar:** con COD cerrado, abre el Administrador de tareas → Procesos → "WebView2 Manager" y mira la columna GPU
  del "WebView2 GPU Process": con la ventana abierta sin tocar nada, minimizada, y en la bandeja (cerrar con la X).
  Minimizada y en la bandeja debe quedar en 0 %. Envía una captura o los números.

## Novedades en v0.2.9
- **Medir de nuevo:** un datacenter bloqueado no se puede medir (Windows bloquea el ping de COD hacia él), así que su
  última medida no cambiaba nunca. Ahora, si esa medida pasa tu Ping máximo por menos de 25 ms y es de una sesión
  anterior (cerraste y abriste LobbyLock) o tiene más de 3 días, el datacenter vuelve a la regla de región hasta que
  un chequeo de servidores de COD lo mida otra vez. Los chequeos de COD son irregulares y no siempre incluyen todos
  los datacenters, así que puede tardar una sesión completa o más; mientras tanto COD puede ponerte en él. El
  resultado nuevo reemplaza a los anteriores; si sigue lento, se bloquea de nuevo. En el panel del datacenter dice
  "Midiendo de nuevo". Los datacenters más lejanos siguen bloqueados. (El ping que se muestra es la mediana de los
  chequeos recientes de ese datacenter.)
- Si una actualización de las listas de servidores quitaría un datacenter de COD (o más de la mitad de sus
  direcciones), se rechaza y se mantiene la lista actual.
- **Probar:** cierra LobbyLock (bandeja → Salir) y ábrelo otra vez. Un datacenter que estaba bloqueado por poco
  debe salir permitido con "Midiendo de nuevo". Después de un chequeo de COD que lo incluya (puede no pasar en todas
  las sesiones) debe mostrar una medida nueva. Envía el zip al terminar, aunque no aparezca una medida nueva.

## Novedades en v0.2.8
- COD ahora a veces comprueba solo algunos servidores. LobbyLock también usa esas comprobaciones parciales (al menos
  5 direcciones dentro de rangos conocidos de servidores de COD, en al menos 3 regiones) para medir el ping, así que las mediciones se actualizan más a
  menudo. En el registro aparecen como "QoS sweep (partial)". El diagnóstico de v0.2.7 sigue activo.

## Novedades en v0.2.7
- Versión de diagnóstico: resume los paquetes UDP pequeños enviados y recibidos, por cualquier puerto local, con
  direcciones dentro de rangos conocidos de servidores de COD (como las comprobaciones de servidores de COD). Estos
  rangos también pueden alojar otros servicios. Registra cantidades, categorías de tamaño, números de puerto y
  duración, pero no direcciones IP ni contenido de los paquetes. El bloqueo no cambia. Juega normal una sesión larga
  y envía el zip.

## Novedades en v0.2.6
- Después de suspender la PC, LobbyLock no bloquea hasta observar el juego 15 s de nuevo (o confirmar que está cerrado), aunque actives el
  filtro o quites la pausa justo al despertar.
- El aviso "LobbyLock se detuvo por un error la última vez" ya no aparece por un rastro viejo de otra sesión.

## Novedades en v0.2.5
- Botón amarillo **Invítame un café** en la barra de arriba, a la derecha de los indicadores de estado. Abre la misma
  página de donación que el menú; es opcional y no cambia nada en la app.

## Novedades en v0.2.4
- **Apoyar LobbyLock** ahora muestra el logo de Buy Me a Coffee. La ventana de LobbyLock ya no puede abrir otras
  páginas web: la única página que puede abrir en tu navegador es la de donación, y los enlaces de la ventana no pueden abrir otras
  aplicaciones.

## Novedades en v0.2.2
- Nuevo **☕ Apoyar LobbyLock** (menú ⋯ y menú de la bandeja): abre la página de Buy Me a Coffee en tu navegador.
  Es opcional; LobbyLock sigue siendo gratis y no cambia nada si donas o no.

## Novedades en v0.2.1
- Si Windows no deja leer algunas reglas de LobbyLock, LobbyLock ya no se queda atascado ("No se cambió nada" en cada
  cambio): las deja como están y usa otro juego de reglas, si hay uno libre. Reglas `B` o `C` **desactivadas** en
  Windows Firewall no bloquean nada; LobbyLock puede reutilizarlas más adelante.
- El zip de comentarios ahora lleva la lista de reglas del momento y, si alguna no se pudo leer, qué parte falló.
  Si te sale el aviso de reglas que no se pudieron leer: **no las borres todavía**, primero envía el zip.

## Novedades en v0.2.0
- El bloqueo ya no se apaga ni un instante cuando LobbyLock actualiza sus reglas (antes, durante 1–2 segundos
  COD podía ver datacenters lejanos justo después de una partida). Si una actualización falla a medias, LobbyLock
  intenta apagar sus reglas (lo seguro) y lo avisa con una notificación y en Actividad.
- Las reglas del firewall ahora van en juegos que se turnan: `LobbyLock - block far game servers 1/N` y
  `LobbyLock - block far game servers B 1/N` (y, rara vez, `C 1/N` tras una actualización interrumpida). Es normal
  ver uno u otro.

## Antes de empezar
- Si tienes una versión anterior abierta: clic derecho al icono de la bandeja → **Salir**, y comprueba en el
  Administrador de tareas que no quede `LobbyLock.exe`. Luego usa solo esta versión (no vuelvas a abrir una
  anterior: no reconoce los juegos de reglas "B" y "C").
- Si algún día tienes que volver a una versión anterior: sal de LobbyLock, abre una terminal como administrador,
  corre **esta** versión con `LobbyLock.exe --cleanup` y comprueba que dice que se quitaron todas las reglas. Si
  dice que quedaron reglas sin resolver, no vuelvas a la versión anterior y avisa a quien te compartió LobbyLock.
- Windows 10/11 de 64 bits, con el Firewall de Windows activado.

## Instalar
**Con el instalador (recomendado):**
1. Si LobbyLock está abierto, sal desde el icono de la bandeja (el instalador no lo cierra por ti).
2. Corre `LobbyLock-vX.Y.Z-setup.exe`. Windows SmartScreen puede decir "Windows protegió tu PC" porque todavía no
   está firmado: **Más información → Ejecutar de todas formas**. Acepta el permiso de administrador.
3. Se instala en `C:\Program Files\LobbyLock` con un acceso directo en el menú Inicio (el del escritorio es
   opcional). Para actualizar, corre el instalador de la versión nueva encima: tu configuración se conserva.
4. Si antes usabas el `.exe` suelto, puedes borrarlo después de instalar (no lo abras junto al instalado).
5. Sigue el tour de 3 pasos. Recomendado: regla **Norteamérica** y **activar el filtro**.

**Sin instalar (solo el .exe):** copia `LobbyLock.exe` a una carpeta fija, por ejemplo `C:\Games\LobbyLock\`,
dale doble clic y acepta el permiso de administrador (SmartScreen: igual que arriba).

## Probar (una sesión normal, 1 hora o más)
1. Con LobbyLock abierto, abre COD. Arriba debe salir **COD abierto** en verde.
2. Juega normal, varias partidas seguidas. Entre partidas COD escanea sus datacenters. Cuando pase:
   - el mapa hace una "onda" y los puntos se pintan verde (permitido) o rojo (bloqueado),
   - en **Datacenters** sale el ping de cada uno.
3. Mueve el slider de **Ping máximo**: el mapa y la lista cambian en vivo. LobbyLock no bloquea el servidor de la
   partida en curso: el cambio espera a que termine la partida. (Si una partida empieza justo en el instante en que
   LobbyLock actualiza sus reglas, puede haber un corte breve: si notas uno, apunta la hora.)
4. En una partida, la tarjeta de arriba a la derecha dice **PARTIDA EN VIVO**, la ciudad y el ping
   (aparece tras 1 minuto de juego).
5. Si el matchmaking se pone lento: **Pausar 30 min**.

## Reglas del firewall
- Menú **⋯** (arriba a la derecha) → **Cuando LobbyLock sale**: por defecto **Apagar el bloqueo** (las reglas
  quedan en el Firewall de Windows pero desactivadas; se reactivan la próxima vez que abras LobbyLock con el
  filtro activado). Otras opciones: **Mantener el bloqueo** o **Borrar las reglas**.
- Se aplica al salir desde la bandeja, al cerrar sesión o apagar Windows y a "Finalizar tarea" en el
  Administrador de tareas. Si LobbyLock se cierra de golpe no se puede aplicar; al reabrirlo lo corrige solo.
- Para ver tus reglas: **⋯** → **Mostrar mis reglas del firewall**, o manualmente en `wf.msc` → **Reglas de
  salida**, grupo "LobbyLock" (UDP, bloquear, programa = `cod.exe` del juego).
- Para quitar todas las reglas de una vez: terminal de administrador y `LobbyLock.exe --cleanup` (con esta
  versión).

## Enviar feedback
Botón **Enviar feedback** (arriba). Se guarda un `.zip` en el Escritorio: envíaselo a la persona que te
compartió LobbyLock junto con:
- ¿Te puso en servidores más cercanos que antes? ¿Cuál fue tu ping en el juego?
- ¿Tardó más el matchmaking?
- ¿Se cayó alguna partida? ¿A qué hora, más o menos?
- ¿Algo confuso o feo en la pantalla? (captura con Win+Shift+S)
- ¿Salió algún aviso amarillo o rojo arriba?
Haz el feedback **al terminar de jugar** (no justo después de abrir LobbyLock). El `.zip` oculta tu carpeta
de usuario y tu nombre de Windows (aparecen como `%USERPROFILE%` y `<user>`).

## Apagar / desinstalar
- **Filtro APAGADO** quita todas las reglas al instante.
- Cerrar la ventana la deja en la bandeja (junto al reloj). Para salir: clic derecho al icono → **Salir**.
  El menú dice qué pasará, por ejemplo **Salir (apaga el bloqueo)**.
- Para borrar todo con el instalador: **Configuración → Aplicaciones → LobbyLock → Desinstalar** (sal de
  LobbyLock antes, también en otras cuentas de Windows de la PC). El desinstalador primero quita las reglas del
  firewall de LobbyLock. Si no puede apagarlas todas, o si detecta otro LobbyLock abierto, se detiene, deja
  LobbyLock instalado (puede que algunas reglas ya estén apagadas) y te dice qué hacer. Si algunas reglas solo se
  pudieron apagar o no se pudieron confirmar como de LobbyLock, te avisa y sigue (esas no se tocan). Al final pregunta
  si también borra la configuración e historial de la cuenta con la que corre el desinstalador (por defecto No).
- Sin instalador: abre una terminal como administrador y corre `LobbyLock.exe --cleanup`, luego borra
  el .exe y la carpeta `%LOCALAPPDATA%\LobbyLock`.

---

## English

**What it is:** LobbyLock measures your real ping to every Call of Duty datacenter and blocks the far ones
in Windows Firewall, so matchmaking puts you on close servers. No router changes.

**This is a beta:** it works and has been tested in real matches, but it may still have bugs. If anything looks
wrong, **Pause 30 min** or **Filter OFF** puts everything back immediately.

**New in v0.2.10:**
- **Less GPU use (issue #1):** the window draws nothing while it is in the tray or minimized, and with the window open
  there are no endless animations anymore (radar, blinking dots, match ring). With Windows "Animation effects" turned
  off there are no animations at all.
- **Test:** with COD closed, open Task Manager → Processes → "WebView2 Manager" and watch the GPU column of "WebView2
  GPU Process": window open and idle, minimized, and in the tray (close with the X). Minimized and in the tray it
  should stay at 0%. Send a screenshot or the numbers.

**New in v0.2.9:**
- **Re-test:** a blocked datacenter can't be measured (Windows drops COD's ping to it), so its last result never
  changed. Now, if that result is less than 25 ms over your Max ping and it is from an earlier session (you closed and
  reopened LobbyLock) or more than 3 days old, the datacenter goes back to the region rule until a COD server check
  measures it again. COD's checks are irregular and don't always include every datacenter, so this can take a whole
  session or longer; until then COD may put you on it. The new result replaces the old ones; if it is still too slow,
  it is blocked again. Its panel says "Re-testing". Farther datacenters stay blocked. (The ping shown is the median of
  that datacenter's recent checks.)
- A server-list update that would remove a COD datacenter (or more than half of its addresses) is refused and the
  current list is kept.
- **Test:** exit LobbyLock (tray → Exit) and open it again. A datacenter that was blocked by a small margin should show
  as allowed with "Re-testing". After a COD server check that includes it (this may not happen in every session) it
  should show a new result. Send the zip when done, even if no new result appeared.

**New in v0.2.8:**
- COD now sometimes checks only some of its servers. LobbyLock also uses these partial checks (at least 5 addresses in
  known COD server ranges, in at least 3 regions) to measure ping, so measurements update more often. They show in the log as
  "QoS sweep (partial)". The v0.2.7 diagnostic stays on.

**New in v0.2.7:**
- Diagnostic build: it summarizes small UDP packets to and from addresses in known COD server ranges, on any local
  port (like COD's server checks). These ranges may also host other services. It records counts, size categories,
  port numbers and duration, but no IP addresses or packet contents. Blocking is unchanged. Play a normal long
  session and send the zip.

**New in v0.2.6:**
- After the PC sleeps, LobbyLock does not block until it has watched the game for 15 s again (or confirmed it is closed), even if you turn the filter on
  or end a pause right after waking.
- The "LobbyLock stopped because of an error last time" notice no longer appears because of an old trace from another session.

**New in v0.2.5:**
- Yellow **Buy me a coffee** button in the top bar, right of the status indicators. It opens the same donation page as
  the menu; it is optional and changes nothing in the app.

**New in v0.2.4:**
- **Support LobbyLock** now shows the Buy Me a Coffee logo. The LobbyLock window can no longer open other web pages:
  the only page it can open in your browser is the donation page, and links in the window cannot launch other apps.

**New in v0.2.2:**
- New **☕ Support LobbyLock** (⋯ menu and tray menu): opens the Buy Me a Coffee page in your browser. It is optional;
  LobbyLock stays free and nothing changes whether you donate or not.

**New in v0.2.1:**
- If Windows will not let LobbyLock read some of its rules, LobbyLock no longer gets stuck ("Nothing was changed" on
  every change): it leaves them as they are and uses another rule set, if one is free. **Disabled** `B` or `C` rules
  in Windows Firewall block nothing; LobbyLock may reuse them later.
- The feedback zip now carries the rules as they are at that moment and, if one could not be read, which part failed.
  If you see the warning about rules that could not be read: **don't delete them yet**, send the zip first.

**New in v0.2.0:**
- Blocking no longer switches off, even for a moment, when LobbyLock updates its rules (before, COD could see far
  datacenters for 1–2 seconds right after a match). If an update fails partway, LobbyLock tries to turn its rules off
  (the safe direction) and tells you with a notification and an Activity entry.
- The firewall rules now come in sets that take turns: `LobbyLock - block far game servers 1/N` and
  `LobbyLock - block far game servers B 1/N` (rarely `C 1/N`, after an interrupted update). Seeing either one is
  normal.

**Before you start:** if an older version is open, right-click the tray icon → **Exit** and check Task Manager
that no `LobbyLock.exe` is left. From then on use only this version (an older one does not recognise the "B" and
"C" rule sets). If you ever need to go back to an older version: exit LobbyLock, open an admin terminal, run
**this** version with `LobbyLock.exe --cleanup` and check it says every rule was removed. If it reports rules it
could not resolve, do not go back; tell whoever shared LobbyLock with you. Windows 10/11 x64 with Windows Firewall on.

**Install (recommended: the installer):** exit LobbyLock from the tray icon if it is open (setup does not close
it for you), then run `LobbyLock-vX.Y.Z-setup.exe`. SmartScreen may warn because it is not signed yet: *More info →
Run anyway*; accept the administrator prompt. It installs to `C:\Program Files\LobbyLock` with a Start menu
shortcut (desktop shortcut optional). To update, run the new version's setup over it: your settings are kept. If you
used the standalone `.exe` before, you can delete it after installing (don't run both). Follow the 3-step tour
(recommended: **North America** rule + **turn the filter on**).
**Without installing:** copy `LobbyLock.exe` to a fixed folder (e.g. `C:\Games\LobbyLock\`), run it, accept the
administrator prompt (SmartScreen as above).

**Test (one normal session, 1 hour or more):** start COD with LobbyLock open (top bar: **COD running** in green)
and play several matches in a row. Between matches COD scans its datacenters: the map shows a ping wave and every
dot turns green (allowed) or red (blocked), and the **Datacenters** list shows each ping. Drag **Max ping** and
watch the map and list update live; LobbyLock does not block the server of the match you are in (the change waits
until the match ends; a match that starts at the exact moment LobbyLock updates its rules may stutter briefly: if you
notice one, note the time). In a match the top-right card shows **LIVE MATCH**, the city and the ping (after 1 minute of
play). If matchmaking gets slow, use **Pause 30 min**.

**Firewall rules:**
- Menu **⋯** (top right) → **When LobbyLock exits**: by default **Turn blocking off** (rules stay in
  Windows Firewall but disabled; they are re-enabled the next time LobbyLock starts with the filter on).
  Other choices: **Keep blocking** or **Remove the rules**.
- It applies on tray Exit, Windows sign-out/shutdown and Task Manager "End task". A hard crash or
  force-kill cannot run it; the next start logs it and re-applies the right state.
- To see your rules: **⋯** → **Show my firewall rules**, or manually in `wf.msc` → **Outbound Rules**,
  group "LobbyLock" (UDP, Block, program = the game's `cod.exe`).
- To remove every rule at once: admin terminal, `LobbyLock.exe --cleanup` (with this version).

**Feedback:** click **Send feedback** (top bar) **after you finish playing** (not right after starting
LobbyLock). A `.zip` lands on your Desktop; send it to whoever shared LobbyLock with you, along with: closer
servers than before? in-game ping? slower matchmaking? did any match drop, and roughly when? anything confusing
or ugly (Win+Shift+S screenshot)? any yellow/red warning at the top? The `.zip` hides your Windows user folder
and user name (shown as `%USERPROFILE%` and `<user>`).

**Turn off / uninstall:** **Filter OFF** removes every rule immediately. Closing the window keeps it in the
tray; right-click the tray icon → **Exit** (the menu says what will happen, e.g. **Exit (turns blocking
off)**). Full removal with the installer: **Settings → Apps → LobbyLock → Uninstall** (exit LobbyLock first, also in
other Windows accounts on the PC). The uninstaller first removes LobbyLock's firewall rules. If it cannot turn them
all off, or it detects another running LobbyLock, it stops, keeps LobbyLock installed (some rules may already be turned off)
and tells you what to do. If some rules could only be turned off or could not be confirmed as LobbyLock's, it tells
you and continues (those are left as they are). At the end it asks whether to delete the settings and history of the
account the uninstaller runs as (default No). Without the installer: run
`LobbyLock.exe --cleanup` from an admin terminal, then delete the .exe and `%LOCALAPPDATA%\LobbyLock`.
