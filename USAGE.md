# satori-sisakulint — guía de uso

Pipeline que lleva el modelo de JSSpector a **GitHub Actions**: descubre workflows
vulnerables en repos públicos, **verifica dinámicamente en Docker** que son
explotables (rutas CIA), propone el fix y **sincroniza los true positives a
Satori**.

```
online-scan.sh   descubrir repos + workflows (con manifest trazable)
      │
sisakulint       análisis estático → candidatos
      │
satori-verify    reproduce el exploit en Docker (act) · fix · lane de IA
      │
sync-finding.sh  publica el TP verificado en Satori
```

---

## 1. Requisitos

| Herramienta | Para qué | Instalar |
|---|---|---|
| **Go 1.26+** | compilar `sisakulint` y `satori-verify` | `brew install go` |
| **Docker** | correr los workflows en sandbox | `brew install colima docker && colima start` |
| **act** | runner de GitHub Actions sobre Docker | `brew install act` |
| **gh** (autenticado) | buscar/bajar workflows | `brew install gh && gh auth login` |
| **satori-v2** (autenticado) | publicar a Satori | ya instalado; token en `~/.satori_credentials.yml` |
| **claude** (opcional) | lane de IA (`--ai`) | Claude CLI autenticado |

> macOS + colima: todos los comandos necesitan el daemon de Docker. Si algo de
> Docker falla, revisá que `colima start` esté corriendo.

---

## 2. Clonar y compilar

```bash
git clone https://github.com/Juaniimedina7/satori-sisakulint
cd satori-sisakulint
git checkout satori/verify-poc        # la rama con todo el desarrollo

colima start                          # levanta Docker
export DOCKER_HOST="unix://$HOME/.colima/docker.sock"   # si docker no lo toma solo

go build -o sisakulint    ./cmd/sisakulint     # el linter estático
go build -o satori-verify ./cmd/satori-verify  # el verificador dinámico
```

---

## 3. Quick start (probar que anda)

```bash
# un caso vulnerable de prueba: escanea → reproduce en Docker → aplica fix → re-verifica
./satori-verify --root satori/verify-poc/cases/vuln --sisakulint ./sisakulint --fix
```
Esperás:
```
✓ VERIFIED  code-injection  .github/workflows/ci.yml:8
            github.event.issue.title
            exploit fired · control clean · fix holds
```

Casos de prueba disponibles en `satori/verify-poc/cases/`:
`vuln` (code-injection), `envvar-vuln`, `output-vuln`, `envpath-vuln`, y sus `*-fixed`.

---

## 4. Las herramientas y sus flags

### 4.1 `satori/online-scan.sh` — descubrir + verificar (+ sincronizar)

Busca en GitHub workflows con fuentes de atacante, baja cada uno y lo pasa por
`satori-verify`.

```bash
bash satori/online-scan.sh [flags]
```

| Flag | Default | Qué hace |
|---|---|---|
| `--limit N` | 15 | cuántos repos verificar (lo que marca la duración) |
| `--pages N` | 1 | páginas de code-search por patrón (más páginas = más volumen) |
| `--per-pattern N` | 30 | resultados por patrón de búsqueda |
| `--keep` | off | conserva los workflows bajados (carpeta de evidencia) |
| `--sync` | off | **publica cada TP a Satori automáticamente** (implica `--keep`) |
| `--repos-file F` | — | replay de un inventario `repo<TAB>path` (salta el discovery) |

Ejemplos:
```bash
# hunt mediano, guardando evidencia
bash satori/online-scan.sh --limit 60 --pages 3 --keep

# hunt + sync automático a Satori (el flujo completo)
bash satori/online-scan.sh --limit 60 --pages 3 --sync

# re-verificar un inventario congelado sin gastar rate-limit de búsqueda
bash satori/online-scan.sh --repos-file mis-repos.tsv --sync
```

Salida: por cada repo `no candidate` / `· not reproduced` / `✓ VERIFIED`, y al
final la lista de TPs + el `online-scan-manifest.tsv` (repo ↔ veredicto ↔ evidencia).

### 4.2 `satori-verify` — verificar un repo/carpeta puntual

```bash
./satori-verify --root <dir> --sisakulint ./sisakulint [flags]
```

| Flag | Default | Qué hace |
|---|---|---|
| `--root DIR` | (requerido) | raíz del repo/checkout a escanear |
| `--sisakulint PATH` | `sisakulint` | ruta al binario de sisakulint |
| `--image IMG` | `node:20-bookworm-slim` | imagen del runner de act |
| `--fix` | off | aplica el fix de sisakulint y re-verifica que frena el exploit (`fix holds`) |
| `--ai` | off | si un code-injection da `not-reproduced`, le pide payloads a Claude y reintenta (propone; el canario decide) |

Ejemplos:
```bash
./satori-verify --root /ruta/al/repo --sisakulint ./sisakulint
./satori-verify --root /ruta/al/repo --sisakulint ./sisakulint --fix
./satori-verify --root /ruta/al/repo --sisakulint ./sisakulint --fix --ai
```

### 4.3 `satori/sync-finding.sh` — publicar un TP a Satori

```bash
bash satori/sync-finding.sh --repo OWNER/NAME --root <dir-evidencia> [flags]
```

| Flag | Qué hace |
|---|---|
| `--repo OWNER/NAME` | (requerido) repo al que se atribuye el finding |
| `--root DIR` | (requerido) carpeta con el workflow a reproducir |
| `--title "..."` | título del reporte (sin `/`) |
| `--dry-run` | muestra el playbook y el comando sin tocar Satori |

Deja el finding como **reporte privado + issue TP/Exploitable** en tu dashboard,
con la reproducción dinámica como evidencia. (El `--sync` del online-scan hace
esto solo.)

### 4.4 `sisakulint` — el linter estático (base)

```bash
GITHUB_TOKEN=$(gh auth token) ./sisakulint --remote OWNER/NAME --format line
./sisakulint --root /ruta/al/repo --rule code-injection --format json
```
Flags útiles: `--root`, `--remote OWNER/NAME`, `--rule`, `--skip-rule`,
`--format text|line|json|sarif`, `--fix` / `--fix=review`, `--explain=all`.

---

## 5. Flujo completo (lo que desarrollamos)

```bash
# 1. hunt con sync automático
bash satori/online-scan.sh --limit 100 --pages 3 --sync

# 2. cada ✓ VERIFIED ya quedó en tu Satori (To report, como TP/Exploitable).
#    Para inspeccionar/reproducir uno a mano, usá su carpeta del manifest:
./satori-verify --root <carpeta-del-manifest> --sisakulint ./sisakulint --fix

# 3. reportar al dueño del repo (sale afuera — tu decisión), desde el dashboard:
satori-v2 issue <ID> channel        # cómo recibe el reporte el repo
satori-v2 issue <ID> advisory       # preview (si el repo tiene private reporting)
satori-v2 issue <ID> publish        # reportar
```

---

## 6. Qué clases de vulnerabilidad cubre

Rutas **CIA** verificadas dinámicamente:

| Clase | Ruta | Cómo se prueba |
|---|---|---|
| `code-injection` | Integridad | el valor del atacante corre como código en `run:` |
| `envvar-injection` | Integridad | newline inyecta una var en `$GITHUB_ENV` |
| `output-clobbering` | Integridad | newline inyecta un output en `$GITHUB_OUTPUT` |
| `envpath-injection` | Integridad | dir del atacante en `$GITHUB_PATH` secuestra un comando |
| `secret-exfiltration` | Confidencialidad | el secret llega a un sink local (canario) |

Cada una exige: **exploit dispara + control benigno limpio** (y con `--fix`, que el fix lo frene).

---

## 7. Precisión (filtros anti falso-positivo)

El pipeline descarta automáticamente:
- Archivos que **GitHub no ejecuta** (`.yml.disable`, `.ymlbk`, etc. — solo `.yml`/`.yaml`).
- Campos que **un atacante externo no controla** (`labels`, `assignees`, `user.login`, ids derivados). Se quedan `title`, `body`, `comment.body`, `head.ref`.
- Todo lo que no reproduce en Docker (`not reproduced` ≠ "seguro": es "no se pudo probar").

---

## 8. Tests

```bash
go test ./actions/verify/ ./cmd/satori-verify/ -timeout 1200s
```
Corren los gates reales en Docker (~4-5 min).

---

## 9. Troubleshooting

| Síntoma | Causa / fix |
|---|---|
| `docker ... cannot connect` | `colima start`; exportá `DOCKER_HOST="unix://$HOME/.colima/docker.sock"` |
| `· not reproduced` en repos reales | el job usa `checkout`/`setup`/secrets que no corren en act, o un `if:` lo bloquea — no es un falso negativo del concepto |
| `no candidate` | el campo no es `github.event.*` controlable, o la fuente es un step-output (no reproducible por evento) |
| hunt se frena en el search | rate-limit de code-search (10/min); esperá ~1 min y recorré, o bajá `--pages` |
| `secret-exfiltration` tarda ~2 min | usa `node:20-bookworm` (con curl/wget), más pesada |

---

Diseño y piezas pendientes (lane de IA completa, `evolve`, corpus de recipes):
ver [`docs/SATORI-PORT.md`](docs/SATORI-PORT.md).
