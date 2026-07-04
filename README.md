# FlagForge CTF Agent

Asistente semi-automatico para maquinas CTF/laboratorio en Kali Linux: HackTheBox, TryHackMe, VulnHub, Docker labs y VMs propias.

No es una herramienta para atacar terceros. Esta pensada para organizar el flujo, automatizar reconocimiento seguro, analizar resultados, guardar evidencias, detectar credenciales/flags en tu workspace y generar un reporte tipo writeup.

## Que hace

- Crea una carpeta por maquina.
- Valida que el objetivo sea privado/laboratorio por defecto.
- Ejecuta Nmap si esta instalado.
- Parsea resultados de Nmap.
- Sugiere pasos por servicio abierto.
- Genera plan de enumeracion web.
- Ejecuta enumeracion segura opcional de web, SMB y FTP.
- Genera comandos preparados por servicio.
- Gestiona credenciales manuales en JSON.
- Muestra estado resumido de la maquina.
- Guarda sesion avanzada en SQLite por maquina.
- Permite reanudar y ver proximos pasos.
- Dashboard local en `127.0.0.1`.
- Gestiona tareas y evidencias.
- Importa salidas de LinPEAS/WinPEAS ya generadas y extrae lineas destacadas.
- Busca credenciales en archivos guardados.
- Busca flags tipo `HTB{}`, `THM{}`, `flag{}` o hashes habituales de flags.
- Genera checklist de escalada de privilegios Linux/Windows.
- Genera reporte Markdown.
- Comprueba herramientas instaladas en Kali.

## Que NO hace

- No explota automaticamente servicios.
- No fuerza credenciales.
- No borra archivos ni modifica objetivos.
- No intenta persistencia.
- No ejecuta payloads peligrosos.
- No salta la confirmacion de entorno autorizado.

## Instalacion en Kali Linux

### 1. Requisitos base

```bash
sudo apt update
sudo apt install -y python3 python3-venv nmap curl
```

Herramientas opcionales recomendadas:

```bash
sudo apt install -y whatweb feroxbuster gobuster nikto smbclient enum4linux-ng
```

### 2. Entrar en la carpeta

```bash
cd flagforge-ctf-agent
```

### 3. Probar ayuda

```bash
python3 flagforge.py --help
```

Opcional: hacerlo ejecutable:

```bash
chmod +x flagforge.py
```

## Flujo de uso completo

### 1. Crear workspace

Ejemplo HackTheBox:

```bash
python3 flagforge.py init --target 10.10.11.234 --name maquina --platform htb --authorized
```

Esto crea:

```text
machines/maquina/
  target.json
  scans/
  notes/
  loot/
  reports/
```

### 2. Comprobar herramientas

```bash
python3 flagforge.py tools
```

### 3. Reconocimiento

```bash
python3 flagforge.py recon --workspace machines/maquina
```

Guarda resultados en:

```text
machines/maquina/scans/
```

### 4. Analizar servicios

```bash
python3 flagforge.py analyze --workspace machines/maquina
```

Genera:

```text
machines/maquina/notes/analysis.md
```

### 5. Enumeracion web

```bash
python3 flagforge.py web --workspace machines/maquina
```

Si quieres que tambien saque cabeceras con curl:

```bash
python3 flagforge.py web --workspace machines/maquina --run-headers
```

Genera:

```text
machines/maquina/notes/web.md
```

### 6. Enumeracion segura por servicio

Ejecuta comprobaciones pasivas o de bajo impacto con herramientas instaladas:

```bash
python3 flagforge.py enum --workspace machines/maquina
```

Solo web:

```bash
python3 flagforge.py enum --workspace machines/maquina --service web
```

Solo SMB:

```bash
python3 flagforge.py enum --workspace machines/maquina --service smb
```

Solo FTP:

```bash
python3 flagforge.py enum --workspace machines/maquina --service ftp
```

Genera:

```text
machines/maquina/notes/enum.md
```

### 7. Comandos preparados por servicio

```bash
python3 flagforge.py commands --workspace machines/maquina
```

Genera o muestra comandos utiles para web, SMB, FTP, SSH y otros servicios detectados.

### 8. Guardar evidencias

Todo lo que encuentres manualmente puedes guardarlo en:

```text
machines/maquina/loot/
machines/maquina/notes/
```

Por ejemplo:

```bash
echo "usuario:password" > machines/maquina/loot/creds.txt
echo "HTB{flag_de_usuario}" > machines/maquina/loot/user.txt
```

### 9. Registrar credenciales manualmente

```bash
python3 flagforge.py cred add --workspace machines/maquina --username usuario --password password --service ssh --host 10.10.11.234 --note "Encontrada en backup"
```

Listar credenciales:

```bash
python3 flagforge.py cred list --workspace machines/maquina
```

Se guardan en:

```text
machines/maquina/loot/credentials.json
```

### 10. Buscar credenciales

```bash
python3 flagforge.py creds --workspace machines/maquina
```

### 11. Buscar flags

```bash
python3 flagforge.py flags --workspace machines/maquina
```

### 12. Checklist de escalada a root/admin

```bash
python3 flagforge.py privesc --workspace machines/maquina
```

Genera:

```text
machines/maquina/notes/privesc.md
```

### 13. Ver estado de la maquina

```bash
python3 flagforge.py status --workspace machines/maquina
```

Muestra target, servicios, credenciales, flags y ruta del reporte.

### 14. Reanudar sesion

```bash
python3 flagforge.py resume --workspace machines/maquina
```

Muestra estado y proximas tareas pendientes.

### 15. Dashboard local

```bash
python3 flagforge.py dashboard --workspace machines/maquina
```

Abre:

```text
http://127.0.0.1:8765
```

El dashboard muestra servicios, credenciales, flags, tareas, evidencias y eventos recientes. Escucha solo en localhost por defecto.

### 16. Gestionar tareas

Listar:

```bash
python3 flagforge.py task list --workspace machines/maquina
```

Añadir:

```bash
python3 flagforge.py task add --workspace machines/maquina --phase web --title "Revisar panel /admin"
```

Marcar completada:

```bash
python3 flagforge.py task done --workspace machines/maquina 1
```

### 17. Gestionar evidencias

Añadir evidencia:

```bash
python3 flagforge.py evidence add --workspace machines/maquina --kind screenshot --title "Panel admin" --path loot/admin.png --note "Acceso con credenciales encontradas"
```

Listar:

```bash
python3 flagforge.py evidence list --workspace machines/maquina
```

### 18. Importar LinPEAS / WinPEAS

FlagForge no descarga ni ejecuta PEAS automaticamente. Primero ejecuta LinPEAS/WinPEAS dentro de tu laboratorio autorizado y guarda la salida en un archivo. Luego importala:

```bash
python3 flagforge.py peas import --workspace machines/maquina --file /ruta/linpeas.txt --type linux
```

Para Windows:

```bash
python3 flagforge.py peas import --workspace machines/maquina --file /ruta/winpeas.txt --type windows
```

Genera notas con lineas interesantes sobre CVEs, passwords, sudo, SUID, capabilities, cron, servicios, etc.

### 19. Generar reporte final

```bash
python3 flagforge.py report --workspace machines/maquina
```

Resultado:

```text
machines/maquina/reports/report.md
```

## Comandos rapidos

```bash
python3 flagforge.py init --target 10.10.11.234 --name maquina --platform htb --authorized
python3 flagforge.py recon --workspace machines/maquina
python3 flagforge.py analyze --workspace machines/maquina
python3 flagforge.py web --workspace machines/maquina --run-headers
python3 flagforge.py enum --workspace machines/maquina
python3 flagforge.py commands --workspace machines/maquina
python3 flagforge.py cred add --workspace machines/maquina --username user --password pass --service ssh
python3 flagforge.py creds --workspace machines/maquina
python3 flagforge.py flags --workspace machines/maquina
python3 flagforge.py privesc --workspace machines/maquina
python3 flagforge.py status --workspace machines/maquina
python3 flagforge.py resume --workspace machines/maquina
python3 flagforge.py dashboard --workspace machines/maquina
python3 flagforge.py report --workspace machines/maquina
```

## Objetivos publicos

Por defecto FlagForge bloquea objetivos que no parecen laboratorio/IP privada. Para CTF normalmente usaras rangos como `10.x.x.x`, `172.16.x.x`, `192.168.x.x`, `.htb`, `.thm`, `.local` o `.lab`.

Si tienes autorizacion escrita para un objetivo publico, puedes crear workspace con:

```bash
python3 flagforge.py init --target ejemplo.com --name ejemplo --authorized --allow-public
```

Usalo solo cuando tengas permiso real.

## Recomendacion para HTB/THM

1. Conecta VPN.
2. Verifica ping o ruta al objetivo.
3. Crea workspace.
4. Ejecuta recon.
5. Analiza.
6. Enumera servicios.
7. Guarda hallazgos en `loot/`.
8. Ejecuta `creds`, `flags`, `privesc`.
9. Genera reporte.

## Filosofia de seguridad

FlagForge automatiza la parte repetitiva, pero mantiene la explotacion bajo control humano. Eso permite practicar, aprender y documentar sin convertir la herramienta en un lanzador irresponsable de exploits.
