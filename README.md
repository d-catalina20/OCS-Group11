# Amazing - Default project of the OCS course
This tool allows the user to perform a plug-and-play attack on ARP and DNS, with SSL stripping capabilities.

# Docker Compose Environment
## The Architecture of the Virtual Network
```mermaid
flowchart LR
    subgraph LAN["LAN Network"]
        direction TB
        Client["Client"]
        Dev["Dev (Attacker)"]
    end

    subgraph WAN["WAN Network"]
        direction TB
        Router["Router"]
        Server["Server (HTTPS)"]

        Router <-->|"TLS(SSL) / NAT"| Server
    end

    Client <--> Router
    Dev <--> Router
```
## How to build and start the Virtual Environment
### 1. Build the image and launch the containers:
```bash
docker compose up -d --build
```
Before moving on, I recommend to check that all 4 containers are up and running:
```bash
docker ps -a
```
### 2. Verify DNS & HTTP Traffic
```bash
docker exec -it sim-client bash # Opens interactive shell on the given container name
dig example.test +short
curl -i https://example.test
curl -i http://example.test # Added support for http version
```
### 3. Clean up
When finished, exit the interactive shell (if that's the case) and stop the environment
```bash
docker compose down
```

### Usefull copy-paste when a reset of the environment is needed
```bash
docker compose down -v && docker compose up -d --build # -v wipes the certs volume (can be omitted)
```

# CLI Usage (`ocs`)

Inside the `sim-dev` container (after building with `docker compose up -d --build`), the CLI is available directly as `ocs` (or via `python3 -m src`). For local development, you can also install it in editable mode:

```bash
pip install -e .
```

## Subcommands

### 1. Inspect Interface & Resolve Host MAC (`info`)
```bash
ocs info
ocs info -i eth0 --resolve 192.168.100.10
```

### 2. ARP Spoofing (`arp`)
Preview a crafted ARP reply without transmitting it:
```bash
ocs arp 192.168.100.10 192.168.100.1
```

Run a timed ARP poisoning experiment (automatically restores the ARP mapping on exit or `Ctrl+C`):
```bash
ocs arp --run --duration 10 --interval 1 192.168.100.10 192.168.100.1
```

### 3. DNS Spoofing (`dns`)
Spoof specific domain(s) (defaults `--spoof-ip` to the attacker's local IP on the chosen interface):
```bash
ocs dns --target example.test --victim-ip 192.168.100.10
```

Spoof multiple domains or all observed DNS `A` queries:
```bash
ocs dns -t example.test -t portal.test --spoof-ip 192.168.100.20 --ttl 60
ocs dns --all --victim-ip 192.168.100.10
```

## Running Unit Tests
```bash
python3 -m unittest discover -s tests -v
```
