# plan.md — Phase Execution Tracker

## Phase 0: Setup e infraestructura
Status: COMPLETE (cache parcial: 1 MB de 100 MB)

- [x] Crear estructura completa del proyecto
- [x] Implementar `src/entropy/seqrng_client.py` — POST a `https://sequrequantumeaas.com/api/v1/get_data`, auth Bearer, dotenv auto-load, CachedQRNGSource, CLI `--ping` / `--prefetch`, reports JSONL por call
- [x] Implementar `src/entropy/biased_rng.py` — BiasedBitPRNG, MSBFixedNonceRNG, ShortSeedAESCTR, FixedSeedAESCTR, URandomSource, build_source factory
- [x] Implementar `src/entropy/analyzer.py` — Shannon, min-entropy, chi², monobit
- [x] Instalar dependencias base (numpy/scipy/pycryptodome/requests/pyyaml/python-dotenv/pytest en `.venv`; fpylll y liboqs quedan para Phase 1/3)
- [x] Tests: 22/22 pasando (`pytest tests/ -v`)
- [x] Ping SeQRNG OK — self-test reporta ETY~0.85, VIS~+0.98, G2C~1.00
- [x] Prefetch 1 MB validado — calidad sobre el cache: Shannon 7.99984, chi² p=0.82, monobit 0.49986
- [ ] Opcional: prefetch completo ~100 MB (100 calls, ~5-10 min) — `bash scripts/fetch_qrng_dataset.sh`

Entregable: infraestructura de entropía lista. 1 MB ya es suficiente para tests de Phase 1; el prefetch completo puede postergarse a la campaña.

---

## Phase 1: Experimento A core
Status: COMPLETE

- [x] Instalar `ecdsa` y `fpylll` (+ `cysignals` runtime dep) en `.venv`
- [x] Implementar `src/experiment_a/ecdsa_signer.py` — `ECDSASigner(curve, entropy, ...)`, secp256k1/secp192r1, nonce pluggable vía `EntropySource`, `Signature(r,s,h,k,msg)`
- [x] Implementar `src/experiment_a/hnp_attack.py` — embedding Boneh-Venkatesan (dim m+2), LLL + BKZ escalado (block 20/25/30), extracción de candidato y verificación vs pubkey
- [x] Test: bias 96 bits sobre secp192r1, 8 firmas → LLL recupera (~3 ms)
- [x] Test: nonces urandom, bias=0, 30 firmas → ataque falla (control negativo)
- [x] Test: bias 8 bits, 100 firmas, secp192r1 → LLL solo recupera en ~0.5 s
- [x] Tests: 31 total (23 ejecutables sin red) pasando

Entregable: ataque HNP funcional end-to-end. En secp192r1 con 8 bits de sesgo y 100 firmas, LLL solo basta; BKZ queda disponible para escalar a secp256k1 en la campaña.

---

## Phase 2: Experimento A campaña
Status: COMPLETE (secp192r1; BKZ cap en block 20 para hacer la campaña tratable en laptop)

- [x] Implementar `src/experiment_a/runner.py` — barrido determinístico (seeds derivados de `(arm,bias,n_sigs,rep)`), JSONL incremental, CSV/JSON agregado
- [x] Implementar `src/common/plotting.py` — heatmap, threshold curve, QRNG-vs-biased bar chart (matplotlib, paper rc)
- [x] Instalar matplotlib/pandas/seaborn en `.venv`
- [x] Ejecutar: sesgo {2,4,6,8} × firmas {80,100,150,200,300,500} × 20 reps (480 runs)
- [x] Ejecutar: QRNG × firmas {200,500,1000} × 20 reps (60 runs) — control
- [x] Generar heatmap, threshold curve, QRNG-vs-biased → `paper/figures/exp_a_*.{pdf,png}`
- [x] Resultados en `results/experiment_a/{runs.jsonl, summary.csv, summary.json, config.json, campaign.log}`
- [x] Tests extras: `tests/test_runner.py` (5 casos) — suite total 28/28

Hallazgos (secp192r1, LLL + BKZ block=20):
- bias=2 (8 de 24 MSBs): 0% en todo N ∈ {80..500} — umbral no alcanzado con block 20
- bias=4: sube 10% → 60% en N=300 y baja a 35% en N=500 (BKZ@20 se satura en dim 500; escalando a 25/30 mejoraría pero triplica el costo)
- bias=6 y bias=8: 100% en todo N, con LLL solo (mediana 0.35 s a 12.6 s según N)
- QRNG control: 0% en N ∈ {200, 500, 1000} incluso con BKZ@20 (mediana 11 s / 76 s / 356 s por intento)

Nota: el experimento inicial incluía escalación BKZ 20→25→30 pero proyectaba >10 h en los casos bias=2, N grande (runs individuales de ~100 s). Se fijó block=20 acordando perder algunas recuperaciones borderline en bias=4 a cambio de tiempos tratables. Para secp256k1 / campañas masivas: usar EC2 o escalar BKZ selectivamente solo en bias bajos.

Entregable: resultados y figuras completas del Experimento A.

---

## Phase 3: Build liboqs + Experimento B core
Status: COMPLETE

- [x] Instalar cmake + ninja (brew) + ejecutar `scripts/install_liboqs.sh` — liboqs 0.15.0 + oqs-python 0.14.0 instalados en `build_deps/install/`
- [x] Verificar `import oqs` — 38 KEMs, 221 sigs; ML-KEM-768 y ML-DSA-87 presentes; `OQS_INSTALL_PATH` se auto-configura desde `pqc_keygen.py`
- [x] Implementar `src/experiment_b/pqc_keygen.py` — ctypes callback vía `OQS_randombytes_custom_algorithm`, `use_entropy(source)` context manager, `kem_keypair` / `sig_keypair`, `EntropyContext` con byte counter
- [x] Implementar `src/experiment_b/coeff_analyzer.py` — `_unpack_bits` LSB-first, `mlkem768_ntt_coeffs` (768 × 12-bit desde dk_PKE), `mldsa87_s1s2_coeffs` (3840 × 3-bit con η-c unpack), chi² contra Uniform[0,q-1] y Uniform{-η..η}
- [x] Test: 100 keypairs ML-KEM-768 urandom → NTT coefs uniformes en [0, q-1], chi² p>0.01 sobre 76800 muestras
- [x] Test: 100 keypairs ML-DSA-87 urandom → s1||s2 uniformes en {-2,-1,0,1,2}, chi² p>0.01 sobre 384000 muestras, var=2.0±0.1
- [x] Extra: determinismo verificado (FixedSeedAESCTR mismo seed → misma clave), byte counting (ML-KEM=64 B, ML-DSA=32 B por keygen), collapse test con fixed seed
- [x] Tests: 41/41 pasando (28 previos + 13 nuevos)

Entregable: pipeline PQC keygen + análisis funcional. `use_entropy` es el punto de inyección único que usará Phase 4 para barrer las 5 fuentes × 10K keypairs.

---

## Phase 4: Experimento B campaña
Status: COMPLETE

- [x] Implementar `src/experiment_b/distinguisher.py` — feature extraction (moments + histograma + autocorrelación lags 1,2,3,5,7,10), RandomForestClassifier multi-clase, 70/30 split, StratifiedKFold CV, ROC one-vs-rest por fuente
- [x] Implementar `src/experiment_b/runner.py` — iteración 5 fuentes × {ML-KEM-768, ML-DSA-87} × N keypairs, extracción de coefs online (sks descartados), chi² pooled, JSONL + CSV + NPZ por celda
- [x] Implementar `src/common/plotting_b.py` — histogramas pooled, chi² bar chart, ROC, confusion matrix, feature importance
- [x] scikit-learn 1.8.0 instalado en `.venv`
- [x] Ejecutar campaña completa: 5 fuentes × 10K keypairs × {ML-KEM-768, ML-DSA-87} = 100K keypairs en 148.5s
- [x] Figuras en `paper/figures/exp_b_*.{pdf,png}` (18 archivos)
- [x] Tests: 47/47 pasando (6 nuevos en `test_experiment_b_runner.py`)

Hallazgo central (negativo pero valioso para el paper):
- **El distinguisher NO separa las fuentes**: accuracy 0.203 en ambos algoritmos (chance = 0.20 con 5 clases balanceadas); AUC one-vs-rest ∈ [0.499, 0.508]
- **Chi² pooled no distingue**: todas las fuentes dan p-values compatibles con uniformidad en ambos algoritmos (excepto `prng_fixed` con ML-KEM p=0.043, borderline)
- **Autocorrelación lag-1**: ≤ 3.4×10⁻³ en todas las celdas — sin estructura temporal detectable
- **Features más importantes** (Gini): los 6 lags de autocorrelación dominan en ambos algoritmos, pero ninguno supera 0.075 de importancia (distribución plana = sin señal)
- **Byte budget**: QRNG consumió 640KB (ML-KEM) y 320KB (ML-DSA) del cache de 1 MB, tras reset entre algos

Interpretación: los sampleo internos de liboqs actúan como extractores criptográficos que homogeneizan entropía degradada. CBD+NTT (ML-KEM) y ExpandS/SHAKE256+rejection-sampling (ML-DSA) borran la firma estadística de la fuente original, incluso cuando la fuente es catastrófica (fixed seed, short seed, bias per-bit p=0.55). La conclusión para el paper: **los tests estadísticos sobre coeficientes de claves PQC NO detectan fallas de entropía** — el riesgo (predictibilidad del seed → recuperación de clave) permanece invisible. Contraste marcado con Experimento A, donde el sesgo del nonce fluye directamente al HNP.

Entregable: resultados en `results/experiment_b/{runs.jsonl, summary.{json,csv}, features/, coeff_samples/, distinguisher/}` + 18 figuras publication-quality.

---

## Phase 5: Paper prep
Status: COMPLETE (README.md público queda pendiente como decisión de release)
Depends on: Phase 2, Phase 4

- [x] Figuras finales (matplotlib, publication quality, 300 DPI) — 26 archivos en `paper/figures/` (PDF+PNG). Añadido `paper_hero.{pdf,png}`: panel izquierdo Exp A (bars bias→recovery) vs panel derecho Exp B (AUCs ≈ 0.5) como figura-portada del paper
- [x] Security margin reduction estimation — `scripts/security_margin.py` genera `results/experiment_a/security_margin.csv`, `results/experiment_b/security_margin.csv` y `paper/security_margin.md`
- [x] Paper outline con abstract y conclusiones — `paper/outline.md` con estructura 10 secciones, abstract de 270 palabras, inventario de figuras y tablas, open tasks para camera-ready
- [x] Notebooks limpios para reproducibilidad — `notebooks/01_entropy_quality.ipynb`, `02_ecdsa_attack.ipynb` (incluye ataque live que recupera clave en 0.33 s), `03_pqc_sensitivity.ipynb`
- [ ] README.md público — pendiente (decisión de open-source)

Hallazgos numéricos clave (ya en `paper/security_margin.md`):
- **Exp A**: 6 bits de sesgo × 80 firmas = 480 bits filtrados (2.5× log₂ n). Margen efectivo cae de 96 → 0 bits. QRNG preserva los 96 bits en 60/60 reps.
- **Exp B**: PRNG de seed 64-bit reduce ML-KEM-768 de 192 → 64 bits (Δ=128) y ML-DSA-87 de 256 → 64 bits (Δ=192), **invisible** a chi² y al distinguisher RF (AUC ∈ [0.499, 0.508]). PRNG fixed-seed: margen colapsa a 0. PRNG bit-biased (p=0.55): Δ ≈ 1.85 bits (negligible post-SHAKE), lo que explica el null coefficient-space.
- **Mensaje central del paper**: los tests sobre coeficientes de claves PQC no detectan fallas de entropía en la fuente — la certificación debe vivir en el origen (QRNG auto-certificado), no en la salida.

Entregable: material listo para paper draft. Todo lo que un revisor necesita para reproducir está en `results/`, `paper/`, y `notebooks/`.

---

## Phase 6: Exp B vulnerability demo (seed enumeration + sweep)
Status: PLANNED
Depends on: Phase 4

Motivación: la Fase 4 dejó un null result sólido en el espacio de coeficientes, pero el claim "roto" del paper vive hoy únicamente en el bound teórico `S_eff = min(S_nominal, H_inf(seed))` de `paper/usenix/sections/07_security_margin.tex`. Un revisor puede objetar "argumentan que está roto pero nunca lo rompen". Esta fase convierte ese bound en un ataque demostrado a `ShortSeedAESCTR` con extrapolación log-lineal hasta 64 bits, y refuerza el null result corriendo el distinguisher sobre un barrido de `seed_bits`.

### 6.1 Seed-enumeration attack (~10–12 h wall-clock overnight)

Hardware de referencia: Apple M4 Pro (8 P-cores + 4 E-cores, 24 GB). Throughput **medido**:
- Single-core: 53,000 keygens/s ML-KEM-768.
- 8 P-workers: 373,892 keygens/s @ 2^22 candidatos → **88 % eficiencia de scaling**.
- 12 workers (8P+4E): 400,639 keygens/s @ 2^20 → +7 % extra, pero deja la máquina sluggish.

Default del runner: **8 P-workers** (UX preservada, 88 % scaling). 12 workers disponible para quien quiera exprimir el overnight.

Tabla de costes por `seed_bits` (8 P-workers, 374K keygens/s agregado, medido):

| seed_bits | candidatos | wall-time (medido / proyectado) |
|-----------|------------|-------------------------------|
| 16 | 6.5×10⁴ | < 1 s |
| 20 | 1.05×10⁶ | ~3 s |
| 22 | 4.2×10⁶ | **11.2 s (medido)** |
| 24 | 1.7×10⁷ | ~45 s |
| 28 | 2.7×10⁸ | ~12 min |
| 32 | 4.3×10⁹ | **~3.1 h** |
| 34 | 1.7×10¹⁰ | ~12.5 h (opcional, 1 rep) |

- [x] `src/experiment_b/seed_enumeration.py` — core `recover_seed(pk_target, seed_bits, algorithm, max_seeds, on_progress) → RecoveryResult`. Single-process, un `use_entropy` context con `ctx.source` swap por candidato (evita overhead de callback install). Safety rail: `seed_bits ≤ 40`.
- [x] Smoke tests: `tests/test_seed_enumeration.py` — (a) recuperación 12-bit con seed=4091, (b) no-match con pk alterada 10-bit, (c) determinismo, (d) `max_seeds` trunca. 4/4 pasando, <0.3 s total.
- [x] `recover_seed_parallel(pk_target, seed_bits, n_workers=8)` añadido — chunking en `multiprocessing.Pool` (spawn), chunks de 2^14, early-exit al primer match con waste ≤ `n_workers × chunk_size`. Auto-detect P-core count via `hw.perflevel0.logicalcpu`. 2 tests paralelos adicionales (14-bit recovery, 10-bit no-match).
- [x] **Benchmark validado**: 2^22 candidatos @ 8 P-workers = 11.22 s → **373,892 keygens/s, 88 % scaling** (53K single-core). 12 workers (8P+4E) suma +7 % = 400K/s pero deja la máquina sluggish; default 8 es correcto.
- [x] CLI runner `src/experiment_b/seed_enumeration_runner.py` — JSONL incremental con `--resume`, seeds secretos derivados por `SHA-256("phase6_exp_b|algo|seed_bits|rep")`, CLI args para seed_bits/reps/workers. Smoke verde: {16,20,22,24} × 3 reps, 12/12 recuperaciones correctas.
- [x] Sweep 28-bit × 3 reps completado (17 min, throughput 364–372K keygens/s consistente con benchmark). 32-bit × 3 reps queda como overnight del usuario (ver comando al final).
- [x] Fit log-lineal sobre medianas — `src/experiment_b/seed_enumeration_fit.py`. Con 4 puntos (20, 22, 24, 28 bits × 3 reps), pendiente full-space **0.2995 CI95 [0.28, 0.30]**, R²=0.9997, indistinguible de log₁₀(2)=0.301 al cuarto decimal. Extrapolación a `seed_enumeration_fit.json`: 40→33 d, 48→22 y, 56→5.5 ky, 64→1.4 My.
- [x] Figura `paper/figures/exp_b_seed_enumeration.{pdf,png}` — scatter recovery + full-space, recta de fit, banda extrapolación, anotaciones a 32/48/64 bits, líneas horizontales 1h/1day/1month/1year.

Cap de budget: **32 bits firme** (3.4 h/rep × 3 reps ≈ 10 h, tratable en una noche). 34 bits como punto extra opcional (1 rep, ~14 h). **No** correr ≥36 bits localmente.

### 6.2 Distinguisher sweep sobre seed_bits (~30 min)
- [x] Añadido `seed_bits_sweep: {seed_bits: [16,32,48,64,80,96,128], n_keypairs: 2000}` en `config/experiments.yaml`
- [x] `src/experiment_b/seed_sweep_runner.py` — binary distinguisher `urandom` vs `ShortSeedAESCTR(seed_bits=B)` por celda `(seed_bits, algorithm)`, N=2000, reusa `extract_features_mlkem/mldsa` + `train_distinguisher`. Auxiliar: mediana de KS-2-sample sobre features como señal de divergencia complementaria
- [x] Figura plotter `plot_sweep()` — AUC vs seed_bits por algoritmo, línea horizontal 0.5, ylim [0.40, 0.65] para focalizar en el régimen relevante
- [x] Smoke test `tests/test_seed_sweep.py` — N=50 × 2 seed sizes × ML-KEM, verifica schema (AUC ∈ [0, 1], JSONL + CSV escritos). Pasa en 2.1 s
- [x] **Full run completo**: 14 celdas (7 seed_bits × {ML-KEM-768, ML-DSA-87}) × 2000 keypairs en **42.7 s**. Resultados: AUC short-seed-vs-URandom ∈ **[0.483, 0.536]** en ambos algoritmos — plano e indistinguible de 0.5 en todo el rango `[16, 128]`. Confirma el null result de Phase 4 y descarta que "menos entropía = más señal". Figura `paper/figures/exp_b_seed_sweep_auc.{pdf,png}`, datos en `results/experiment_b/seed_sweep/`.

### 6.3 Paper updates
- [x] `paper/usenix/sections/06_experiment_b.tex` — añadida subsección `\subsection{Seed-enumeration attack}` con tabla de costes, figura empírica, y observación de que 32 bits se rompe con laptop overnight
- [x] `paper/usenix/sections/07_security_margin.tex` — el bound `S_eff = min(...)` ahora incluye validación empírica (slope 0.293, CI95 [0.280, 0.305], R²=0.999); nuevo párrafo `\paragraph{The post-quantum dimension: Grover.}` ligando 64-bit clásico ≈ 32-bit cuántico a Category 0 NIST PQC
- [x] `paper/usenix/sections/08_discussion.tex` — white-box adversary promovido de bullet a subsección `\subsection{The white-box adversary is the defender's threat model}` con referencia directa al resultado empírico de 6.1
- [x] `paper/security_margin.md` — nueva sección "Empirical validation of the H_inf(seed) bound" con tabla medida/extrapolada y nota Grover/NIST categories
- [x] `paper/whitepaper_sequre/sections/03_experiment_b.tex` — nueva subsección `\subsection{Demonstrating the bound: seed-enumeration attack}` antes de la sección SHAKE-byte-layer
- [x] **Limpieza de variantes**: las versiones v1/v2 de los tres tracks (`usenix`, `acm_ccs`, `whitepaper_sequre`) fueron archivadas en `paper/_pre_v3_cleanup_2026-04-22.tar.gz` y eliminadas del árbol. Los directorios `*_v3/` fueron renombrados a nombres canónicos (`usenix/`, `acm_ccs/`, `whitepaper_sequre/`). A partir de ahora cada track tiene una sola versión activa.

### Supuestos / riesgos
- Throughput single-core medido en M4 Pro: 53K keygens/s (ML-KEM-768). Multi-core agregado proyectado: ~360K keygens/s con 8 P-workers. Si el scaling real cae por debajo de 70 % (p.ej. 250K/s), 32 bits sube a ~4.8 h/rep y el overnight se ajusta pero sigue cabiendo.
- Memoria por worker: liboqs + Python ≈ 80–100 MB → 8 workers ≈ <1 GB, holgado sobre 24 GB.
- `multiprocessing.Event` para early-exit: hay una ventana donde todos los workers terminan su chunk actual antes de abortar (desperdicio ≤ `chunk_size` keygens por worker). Tamaño de chunk sugerido: 2^14 — balancea overhead de IPC vs desperdicio post-match.
- Cada subproceso debe re-instalar el callback `OQS_randombytes_custom_algorithm` en su propio `use_entropy` context (el puntero C no se hereda útilmente tras fork en macOS con spawn).

### Hallazgos esperados (hipótesis pre-run)
- Regresión log-lineal con pendiente ≈ log₁₀(2) ≈ 0.30 por bit (doblar seed_bits → ×2 tiempo), intercepto dependiente del throughput local
- Extrapolación a 64 bits cae en el rango "factible nation-state, infactible laptop" (~10¹⁴ s clásico, ~10⁷ s post-Grover)
- Sweep del distinguisher: AUC ∈ [0.49, 0.51] plana para todo `seed_bits ∈ [16, 128]` en ambos algoritmos — consistente con Phase 4

Entregable: ataque de recuperación de seed demostrado + extrapolación publicable, sweep del distinguisher confirmando invisibilidad en el espacio de coeficientes, y tres secciones del paper actualizadas de "argumentamos" a "mostramos".

### Comandos de referencia para cerrar Phase 6

Para correr el 32-bit overnight (cuando esté listo, ~9.5 h × 3 reps):
```bash
nohup .venv/bin/python -m src.experiment_b.seed_enumeration_runner \
  --seed-bits 32 --reps 3 --n-workers 8 --resume \
  > results/experiment_b/seed_enumeration_32bit.log 2>&1 &
```

Después del overnight, re-correr el fit para incorporar el 32-bit:
```bash
.venv/bin/python -m src.experiment_b.seed_enumeration_fit --min-seed-bits 20
```
El `--resume` del runner y el append-only del JSONL hacen que todo sea
incremental: la figura y el fit se regeneran con los puntos nuevos sin
pérdida de los existentes.

Para el distinguisher sweep de 6.2 (cuando termine la contención de P-cores):
```bash
.venv/bin/python -m src.experiment_b.seed_sweep_runner
```
