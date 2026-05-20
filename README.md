# entropy-matters

Proyecto de investigación: ¿cuánta seguridad criptográfica se pierde
cuando el generador de aleatoriedad está degradado? Dos experimentos
comparando QRNG (SeQRNG) vs PRNGs sesgados/débiles, sobre ECDSA y los
algoritmos post-cuánticos ML-KEM-768 / ML-DSA-87.

## Empezá por acá

**→ [`paper/explicacion.md`](paper/explicacion.md)**

Documento explicativo en lenguaje simple. Cubre qué hicimos, por qué,
qué encontramos, y cómo está organizada la carpeta de resultados.
Linkea al código fuente y a los archivos de datos en cada paso.

Si tenés 60 segundos, abrí en este orden:

1. [`paper/figures/paper_hero.pdf`](paper/figures/paper_hero.pdf) — el resultado central de un vistazo.
2. [`paper/figures/exp_a_heatmap.pdf`](paper/figures/exp_a_heatmap.pdf) — cuánto sesgo cuesta la clave en ECDSA.
3. [`paper/figures/exp_b_seed_enumeration.pdf`](paper/figures/exp_b_seed_enumeration.pdf) — el ataque demostrado a seed chico en ML-KEM.
4. [`paper/figures/exp_b_seed_sweep_auc.pdf`](paper/figures/exp_b_seed_sweep_auc.pdf) — la prueba visual de que ningún test estadístico ve nada.

## Estructura del repo

```
src/
  entropy/         fuentes de aleatoriedad (QRNG, PRNGs sesgados/débiles)
  experiment_a/    ECDSA + ataque HNP por reticulados (fpylll)
  experiment_b/    PQC keygen via liboqs + análisis estadístico + ataque seed-enumeration
  common/          plotting compartido
results/
  experiment_a/        campaña ECDSA (540 ataques)
  experiment_b/        campaña PQC (100K keypairs) + Phase 6 (vulnerabilidad)
  experiment_b_shake/  análisis byte-layer pre-SHAKE
paper/
  explicacion.md            ← entry point (lenguaje simple)
  outline.md                outline académico
  security_margin.md        números exactos del bound S_eff
  methodology_walkthrough.md recorrido detallado del método
  shake_distance_analysis.md análisis de la capa SHAKE
  figures/                  26 figuras finales (PDF + PNG, 300 DPI)
  usenix/  acm_ccs/  whitepaper_sequre/   tracks del paper
notebooks/      Jupyter para reproducir los hallazgos centrales
config/         parámetros de cada corrida
scripts/        install_liboqs.sh, fetch_qrng_dataset.sh, security_margin.py
plan.md         tracker fase a fase con todos los hallazgos numéricos crudos
```

## Reproducir

```bash
pip install -r requirements.txt
bash scripts/install_liboqs.sh
python -m src.entropy.seqrng_client --prefetch     # requiere SEQRNG_TOKEN
python -m src.experiment_a.runner                  # ~30–60 min
python -m src.experiment_b.runner                  # ~2.5 min
python -m src.experiment_b.seed_enumeration_runner # ~17 min (16–28 bits)
python -m src.experiment_b.seed_sweep_runner       # ~43 s
pytest tests/ -v
```

Todo corre en CPU (Apple M4 Pro 24 GB usado como referencia). Ver
[`CLAUDE.md`](CLAUDE.md) para constraints técnicos y comandos.
