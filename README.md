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
