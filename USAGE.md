# satori-sisakulint — uso

Lleva el modelo de JSSpector a **GitHub Actions**: descubre workflows vulnerables,
**verifica en Docker** que son explotables (CIA), propone el fix y **sincroniza los
true positives a Satori**.

## Setup

```bash
git clone https://github.com/Juaniimedina7/satori-sisakulint
cd satori-sisakulint && git checkout satori/verify-poc

# requisitos: Go, Docker (colima), act, gh (auth), satori-v2 (auth)
brew install go colima docker act gh
colima start
export DOCKER_HOST="unix://$HOME/.colima/docker.sock"

go build -o sisakulint ./cmd/sisakulint
go build -o satori-verify ./cmd/satori-verify
```

## Probar que anda

```bash
./satori-verify --root satori/verify-poc/cases/vuln --sisakulint ./sisakulint --fix
# → ✓ VERIFIED  code-injection  ·  exploit fired · control clean · fix holds
```

## El flujo completo (lo que hace)

```bash
# descubre repos reales, verifica en Docker y SINCRONIZA cada TP a Satori solo
bash satori/online-scan.sh --limit 60 --pages 3 --sync
```
Cada `✓ VERIFIED` queda en tu dashboard de Satori (To report, como TP/Exploitable),
con la reproducción como evidencia. Al final deja un `online-scan-manifest.tsv`
(repo ↔ veredicto ↔ evidencia).

## Flags

**`online-scan.sh`** — `--limit N` (repos) · `--pages N` (volumen) · `--sync` (publica a Satori) · `--keep` (guarda evidencia) · `--repos-file F` (replay sin buscar)

**`satori-verify`** — `--root DIR` · `--sisakulint PATH` · `--fix` (aplica y verifica el fix) · `--ai` (rescate con Claude; propone, el canario decide)

**`sync-finding.sh`** — `--repo OWNER/NAME` · `--root DIR` · `--title "..."` (publica un TP puntual a Satori)

## Qué cubre (rutas CIA)

`code-injection`, `envvar-injection`, `output-clobbering`, `envpath-injection`
(Integridad) y `secret-exfiltration` (Confidencialidad). Cada una exige: exploit
dispara **+** control benigno limpio. Filtra FP automáticamente (archivos que
GitHub no corre, campos no controlables por el atacante).

## Reportar al dueño (desde Satori)

```bash
satori-v2 issue <ID> channel     # cómo recibe el reporte el repo
satori-v2 issue <ID> publish     # reportar (sale afuera — tu decisión)
```

Diseño + piezas pendientes (lane de IA completa, `evolve`): ver `docs/SATORI-PORT.md`.
