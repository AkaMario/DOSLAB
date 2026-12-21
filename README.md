# ddos-lab

Generador de carga DDoS multi-vector. Se ejecuta directamente con Python, sin Docker
ni dependencias externas, con un solo comando:

```bash
python3 ddoslab.py <ip> <frecuencia> <si|no>
```

- `<ip>`: IP o dominio objetivo.
- `<frecuencia>`: peticiones/s para HTTP; paquetes/s para `syn`, `udp`, `dns` e `icmp`.
- `<si|no>`: si cambia constantemente la IP de origen:
  - `si`: rota `X-Forwarded-For` en cada petición HTTP y la IP origen en cada SYN.
  - `no`: usa la IP local real como origen fijo.

La rotación aplica a `http` y `syn`. Los vectores `udp`, `dns` e `icmp` usan la IP
local real; `slowloris` no rota IPs.

## Contenido

| Ruta | Qué es |
|---|---|
| `ddoslab.py` | herramienta CLI (solo stdlib de Python) |
| `README.md` | esta documentación |

## Requisitos

- Python 3.9+ (sin dependencias externas).
- Para `syn` e `icmp`: root o `CAP_NET_RAW` (`sudo`).
- Si usas un dominio, debe resolver por DNS; también puedes pasar la IP directa.

## Uso rápido

```bash
cd ddos-lab

# plan sin tráfico
python3 ddoslab.py 192.168.1.10 500 si --dry-run

# ver vectores y ayuda
python3 ddoslab.py --list

# HTTP flood 10s a 500 req/s rotando IP de origen
python3 ddoslab.py 192.168.1.10 500 si --port 8080 --duration 10

# HTTP flood con IP fija
python3 ddoslab.py 192.168.1.10 500 no --port 8080 --duration 10

# slowloris (200 conexiones, 30s)
python3 ddoslab.py 192.168.1.10 500 si --vector slowloris --conns 200 --port 8080 --duration 30

# SYN flood a 2000 paq/s rotando IP origen (requiere root)
sudo python3 ddoslab.py 192.168.1.10 2000 si --vector syn --port 80 --duration 10

# DNS flood contra el resolver indicado
python3 ddoslab.py 192.168.1.10 1000 si --vector dns --dns-server 192.168.1.10 --dns-port 5353 --duration 10

# mixed: http + slowloris + udp (+ syn/icmp si hay root)
python3 ddoslab.py 192.168.1.10 1000 no --vector mixed --port 8080 --duration 10

# URL con esquema (https -> puerto 443)
python3 ddoslab.py https://ejemplo.com 500 si --duration 10
```

## Vectores

| Vector | Capa | Permisos | Qué hace |
|---|---|---|---|
| `http` | L7 | usuario | GET flood con `X-Forwarded-For` y User-Agent aleatorios (default) |
| `slowloris` | L7 | usuario | Muchas conexiones con cabeceras parciales que se mantienen abiertas |
| `syn` | L4 | root | SYN con IP origen spoofeada aleatoria (o IP real si `no`) |
| `udp` | L4 | usuario | ráfagas UDP de 64–1024 bytes |
| `dns` | L7/53 | usuario | consultas DNS aleatorias (`A`/`AAAA`/`TXT`) |
| `icmp` | L3 | root | echo request (ping flood) |
| `mixed` | varias | según | http + slowloris + udp + syn + icmp |
| `all` | todas | según | incluye dns |

## Opciones

```
--vector {http,slowloris,syn,udp,dns,icmp,mixed,all}   (default: http)
--port N            puerto destino (80/443 según esquema)
--dns-server IP     resolver para --vector dns (default: el objetivo)
--dns-port N        puerto DNS (default 53)
--duration S        segundos (default 30)
--workers N         hilos (default: derivado de la frecuencia)
--conns N           conexiones simultáneas de slowloris
--keepalive S       cada cuánto slowloris manda cabecera extra (default 5)
--timeout S         timeout de socket (default 3)
--dry-run           muestra el plan sin enviar tráfico
--list              lista vectores y ayuda
```

## Herramientas ya existentes que puedes instalar

| Herramienta | Uso | Instalación (Fedora / Debian) |
|---|---|---|
| **hping3** | SYN/UDP/ICMP con `--flood --rand-source` | `sudo dnf install hping3` / `sudo apt install hping3` |
| **slowhttptest** | slowloris, slow POST, slow read | `sudo dnf install slowhttptest` / `sudo apt install slowhttptest` |
| **dnsperf** | flood DNS con `-Q` consultas/s | `sudo dnf install dnsperf` / `sudo apt install dnsperf` |
| **wrk** | carga HTTP con scripts Lua (XFF rotativo) | `sudo dnf install wrk` / `sudo apt install wrk` |
| **ab** | ApacheBench | `sudo dnf install httpd-tools` / `sudo apt install apache2-utils` |
| **BoNeSi** | simulador de botnet con IPs aleatorias | `git clone https://github.com/Markus-Go/bonesi && make` |
| **MHDDoS-Pro** | framework L4/L7 con proxies | `git clone https://github.com/MatrixTM/MHDDoS && pip install -r requirements.txt` |
| **DDoS-Ripper** | L4/L7 con proxy rotativo | `git clone https://github.com/palahsu/DDoS-Ripper` |
| **t50** | protocolos mixtos con spoofing | `sudo dnf install t50` / `sudo apt install t50` |
| **mausezahn / trafgen** | generación a línea de tasa | `sudo dnf install netsniff-ng` |
| **Ostinato** | generador de tráfico con GUI | `sudo dnf install ostinato` |
| **Scapy** | paquetes a medida (Python) | `pip install scapy` |

Con `hping3`, `slowhttptest`, etc. puedes apuntar al mismo objetivo que uses con `ddoslab.py`.

## Cómo leer tus timeouts mientras corres la prueba

```bash
# en el servidor/NAS
ss -lnt                                        # Send-Q = backlog por socket
ss -tan state syn-recv | wc -l                 # conexiones a medio abrir
nstat -az TcpExtListenOverflows TcpExtListenDrops TcpExtTCPReqQFullDrop
conntrack -C; cat /proc/sys/net/netfilter/nf_conntrack_max
tcpdump -ni any host <IP_OBJETIVO> and port 8080    # RST vs SYN sin respuesta vs cuelgue
```

- `RST` inmediato → puerto cerrado, no es timeout.
- `SYN` sin `SYN-ACK` → firewall/backlog lleno.
- `SYN-ACK` y silencio → timeout de aplicación (`slowhttptest` te marca cuándo cierra).
