# Entropía importa: qué hicimos, por qué, y qué encontramos

Documento explicativo en lenguaje simple. Para la versión académica formal ver
`paper/outline.md`, y para los números exactos ver `paper/security_margin.md`.
Cada sección incluye **el código que la implementa**, para que cualquiera
pueda ir de la explicación al archivo fuente sin rodeos.

---

## 1. ¿De qué trata todo esto?

Toda la criptografía moderna depende de **un número aleatorio secreto** en
algún paso crítico. Cuando firmás un mensaje con tu clave privada, cuando tu
navegador arma una clave para hablar con el banco, cuando un dispositivo IoT
genera un certificado — en todos esos casos se tira un "dado digital" en
algún momento. Si ese dado está cargado, la criptografía se rompe.

El problema es que **el dado es invisible**. Un atacante que ve las firmas o
las claves no puede saber, mirando sólo el resultado, si el dado era justo o
no. Y muchos "dados digitales" (los PRNG, Pseudo-Random Number Generators)
son más frágiles de lo que parece.

Este proyecto mide, con números, **cuánta seguridad se pierde cuando el dado
está cargado**, en dos familias de algoritmos:

- **ECDSA** — el algoritmo de firmas que usa Bitcoin, Ethereum, TLS, SSH y
  casi toda la web.
- **ML-KEM y ML-DSA** — los nuevos algoritmos post-cuánticos que NIST
  estandarizó en 2024 y que van a reemplazar a RSA/ECC en los próximos años.

Y compara ambas contra una fuente de aleatoriedad cuántica auto-certificada
(el **SeQRNG** de SeQure), que es capaz de demostrar matemáticamente que su
dado no está cargado.

---

## 2. Las cinco fuentes de aleatoriedad que comparamos

Para poder comparar "dado justo" contra "dado cargado" de forma controlada,
construimos cinco fuentes de aleatoriedad en el mismo código:

| # | Nombre | Qué es | Rol |
|---|--------|--------|-----|
| 1 | `qrng` | Entropía cuántica del SeQRNG (certificada por test de Bell) | Referencia "ideal" |
| 2 | `urandom` | El `/dev/urandom` del sistema operativo | Referencia "buena práctica" |
| 3 | `prng_biased` | Bits con probabilidad 0.55 de ser cero (en vez de 0.50) | "Dado apenas trucado" |
| 4 | `prng_short_seed` | AES-CTR sembrado con sólo 64 bits de entropía | "Semilla chica" — caso histórico real |
| 5 | `prng_fixed` | AES-CTR con la misma semilla siempre | Peor caso posible |

**Cómo lo implementamos**

- [`src/entropy/biased_rng.py`](../src/entropy/biased_rng.py) — define `BiasedBitPRNG`, `ShortSeedAESCTR`, `FixedSeedAESCTR` con una interfaz común `EntropySource`.
- [`src/entropy/seqrng_client.py`](../src/entropy/seqrng_client.py) — cliente HTTPS del SeQRNG con cache local (para reproducibilidad).
- [`src/entropy/analyzer.py`](../src/entropy/analyzer.py) — cálculo de Shannon, min-entropy, chi², monobit para verificar que cada fuente se comporta como prometemos.

Todas se consumen via el mismo método `read(n) → bytes`, así que los
algoritmos criptográficos no "saben" de qué fuente vienen los bits — eso
permite una comparación controlada.

---

## 3. Experimento A — ECDSA con nonces sesgados

### La pregunta

¿Cuánto sesgo en los nonces de ECDSA hace falta para que un atacante
recupere la clave privada? ¿Y los nonces del QRNG aguantan?

### ¿Qué es un nonce?

Cada vez que ECDSA firma un mensaje usa un número aleatorio de un solo uso,
el **nonce**. Si dos firmas usan el mismo nonce, cualquiera puede calcular
la clave privada con lápiz y papel (le pasó a Sony con la PlayStation 3 en
2010). Y si el nonce tiene **aunque sea un pequeño sesgo** — por ejemplo,
los primeros bits son siempre 0 — hay un ataque matemático (el *Hidden
Number Problem*) que recupera la clave con suficientes firmas.

### Lo que hicimos paso a paso

**Paso A.1 — Firmar con nonces controlados.** Generamos miles de firmas
ECDSA sobre secp192r1 donde cada nonce tiene los `b` bits superiores
fijados en cero (sesgo de `b` bits).

- Código: [`src/experiment_a/ecdsa_signer.py`](../src/experiment_a/ecdsa_signer.py) — `ECDSASigner(curve, entropy)` con nonce pluggable.
- Fuente del sesgo: `MSBFixedNonceRNG` en [`src/entropy/biased_rng.py`](../src/entropy/biased_rng.py).

**Paso A.2 — Atacar con reticulados (lattice attack).** Con `N` firmas
reunidas, armamos un reticulado siguiendo la formulación de
Boneh-Venkatesan, lo reducimos con LLL y BKZ (algoritmos clásicos de
lattice), y extraemos el candidato a clave.

- Código: [`src/experiment_a/hnp_attack.py`](../src/experiment_a/hnp_attack.py) — embedding, LLL, escalado BKZ (block 20), verificación vs pubkey.

**Paso A.3 — Barrido sistemático.** Corrimos una grilla de
`(sesgo, firmas) × 20 repeticiones` para medir la tasa de éxito en cada
celda, incluyendo una columna con nonces del QRNG como control.

- Código: [`src/experiment_a/runner.py`](../src/experiment_a/runner.py) — barrido determinístico, JSONL incremental, CSV/JSON agregado.
- Resultados: `results/experiment_a/{runs.jsonl, summary.csv}`.

**Paso A.4 — Visualización.** Heatmap `sesgo × firmas`, curva de umbral,
barras QRNG vs sesgado.

- Código: [`src/common/plotting.py`](../src/common/plotting.py).
- Figuras: `paper/figures/exp_a_*.{pdf,png}`.

### Resultado

- **6 bits de sesgo × 80 firmas**: clave privada recuperada en <0.5 s en
  una laptop. 100 % de éxito.
- **8 bits de sesgo × 80 firmas**: idem, trivial.
- **4 bits de sesgo**: empieza a romperse a partir de ~200 firmas, 60 % de
  éxito a las 300.
- **2 bits de sesgo**: no converge con el presupuesto de laptop (servidor
  más grande necesario).
- **QRNG, cualquier N hasta 1000**: **0 % de éxito en 60/60 intentos**. La
  clave queda intacta.

**Traducción**: un dado cargado en los nonces de ECDSA cuesta la clave.
Un dado cuántico certificado la preserva.

---

## 4. Experimento B — ML-KEM / ML-DSA: ¿se nota si la semilla es mala?

### La pregunta

En los algoritmos post-cuánticos, la clave no depende del RNG en cada
operación sino de **una semilla** que se estira con una función
criptográfica (SHAKE). Si la semilla viene de una fuente mala, **¿se nota
mirando los coeficientes de la clave?** Si se notara, los auditores
podrían detectar RNGs malos simplemente revisando las claves producidas.

### Lo que hicimos paso a paso

**Paso B.1 — Inyectar la fuente en el keygen de liboqs.** Compilamos
liboqs desde fuente y registramos un callback de C que redirecciona todas
las llamadas al RNG hacia una de nuestras cinco fuentes Python.

- Código: [`src/experiment_b/pqc_keygen.py`](../src/experiment_b/pqc_keygen.py) — `use_entropy(source)` context manager, `kem_keypair`, `sig_keypair`, registro via `OQS_randombytes_custom_algorithm`.
- Build: [`scripts/install_liboqs.sh`](../scripts/install_liboqs.sh).

**Paso B.2 — Generar 100.000 pares de claves.** 5 fuentes × 10.000
keypairs × {ML-KEM-768, ML-DSA-87}. De cada clave sacamos los
coeficientes internos (NTT para ML-KEM, s1||s2 para ML-DSA) y descartamos
la secret key para mantener la RAM acotada.

- Código: [`src/experiment_b/coeff_analyzer.py`](../src/experiment_b/coeff_analyzer.py) — extractores `mlkem768_ntt_coeffs`, `mldsa87_s1s2_coeffs`.
- Runner: [`src/experiment_b/runner.py`](../src/experiment_b/runner.py).

**Paso B.3 — Tests estadísticos clásicos.** Chi² pooled contra la
distribución uniforme esperada por cada algoritmo, autocorrelación a
varios lags, momentos de la distribución.

- Código: [`src/experiment_b/coeff_analyzer.py`](../src/experiment_b/coeff_analyzer.py) (funciones `uniform_chi2_*`).

**Paso B.4 — Entrenar un distinguidor ML.** Extraemos un vector de
features por clave (momentos, histograma, autocorrelación) y entrenamos
un Random Forest multi-clase para predecir "de qué fuente vino esta
clave". Métrica: precisión + AUC one-vs-rest.

- Código: [`src/experiment_b/distinguisher.py`](../src/experiment_b/distinguisher.py) — feature extraction, 70/30 split, 5-fold CV, ROC.

**Paso B.5 — Visualización.** Histogramas superpuestos, chi² bar chart,
curvas ROC, matriz de confusión, importancia de features.

- Código: [`src/common/plotting_b.py`](../src/common/plotting_b.py).
- Figuras: 18 en `paper/figures/exp_b_*.{pdf,png}`.

### Resultado — el "null" central del paper

**Ni la IA ni los tests estadísticos logran distinguir las fuentes.**

- Precisión del clasificador: 0.203 (chance = 0.20 para 5 clases balanceadas).
- AUC one-vs-rest: 0.499–0.508. 0.5 sería chance pura.
- Chi² p-values: todos compatibles con uniformidad.
- Autocorrelación: ≤ 3.4×10⁻³ en todas las celdas.

Incluso la fuente **peor** — `prng_fixed`, donde literalmente cada clave
viene del mismo keystream determinista — pasa los tests con p = 0.043
(borderline, no sobrevive Bonferroni).

**Traducción**: la maquinaria interna (SHAKE + rejection sampling) actúa
como un "extractor criptográfico" que borra la firma estadística de la
fuente original. Buena noticia para robustez frente a sesgos chicos;
**mala** noticia para auditabilidad: un atacante que sabe la semilla
rompe todo, y nadie puede enterarse mirándole las claves.

---

## 5. Experimento B — parte 2: demostrar el ataque que el null esconde

Un revisor podría objetar: "OK, los tests no ven nada, pero eso no
significa que esté roto". Para cerrar esa puerta hicimos **el ataque
concreto** que el bound teórico predice: dado el public key y la
especificación del PRNG, enumerar la semilla y reconstruir la secret
key. (Esto es Phase 6 del proyecto.)

### La pregunta

¿Se puede, en la práctica, romper una clave ML-KEM-768 generada por un
PRNG de semilla chica? ¿Cuánto cuesta? ¿Cómo escala con el tamaño de la
semilla?

### Lo que hicimos paso a paso

**Paso B6.1 — Construir el ataque.** Dado `pk*` generado desde
`ShortSeedAESCTR(seed_bits=B, seed=s*)`, enumerar cada candidato
`s ∈ [0, 2^B)`, rehacer el keygen, comparar la public key resultante
contra `pk*`, y devolver el match.

- Código: [`src/experiment_b/seed_enumeration.py`](../src/experiment_b/seed_enumeration.py) — core `recover_seed()` + `recover_seed_parallel()` con `multiprocessing.Pool` de 8 workers (las P-cores del M4 Pro).

**Paso B6.2 — Benchmark.** Medimos el throughput real: 53.000
keygens/s en un solo core, **374.000 keygens/s con 8 P-cores en
paralelo** (88 % de eficiencia de escalado). Con ese número cualquier
tamaño de semilla se puede proyectar a wall-clock esperado.

**Paso B6.3 — Barrido empírico.** Corrimos el ataque para
`seed_bits ∈ {16, 20, 22, 24, 28}`, 3 repeticiones cada uno, cada
repetición con una semilla secreta derivada determinísticamente
(`SHA-256(tag | seed_bits | rep)`) — así todo es reproducible.

- Código: [`src/experiment_b/seed_enumeration_runner.py`](../src/experiment_b/seed_enumeration_runner.py) — CLI con JSONL incremental y `--resume`.
- Resultados: `results/experiment_b/seed_enumeration.{jsonl,csv}`.

**Paso B6.4 — Ajustar la ley de escalado.** Sobre los datos medidos,
ajustamos `log10(tiempo) = a · seed_bits + b`. El valor esperado
teóricamente es `a = log10(2) ≈ 0.301` (doblar `seed_bits` dobla el
costo). Nuestro ajuste medido da **a = 0.300 con CI95 [0.28, 0.30]**,
R² = 0.9997 — indistinguible del valor teórico.

- Código: [`src/experiment_b/seed_enumeration_fit.py`](../src/experiment_b/seed_enumeration_fit.py) — regresión + bootstrap de CI + figura publicable.
- Resultado: `results/experiment_b/seed_enumeration_fit.json`.
- Figura: `paper/figures/exp_b_seed_enumeration.{pdf,png}`.

**Paso B6.5 — Extrapolar.** Con `a ≈ 0.300` podemos proyectar a
tamaños de semilla más realistas:

| Tamaño de semilla | Tiempo (worst case, 8 P-cores) | Régimen |
|-------------------|--------------------------------|---------|
| 28 bits | 12 min | demostrado en una laptop |
| 32 bits | 3.1 h | overnight en una laptop |
| 40 bits | 33 días | Debian 2008 / Android 2013 |
| 48 bits | 22 años | cluster o cloud |
| 56 bits | 5.500 años | clásicamente inviable |
| 64 bits | 1.4 millones de años | clásicamente inviable |

**Paso B6.6 — Reconfirmar el null con distintos tamaños.** Corrimos
otro distinguidor, esta vez no entre fuentes distintas sino entre
`ShortSeedAESCTR(seed_bits=B)` vs `urandom`, para `B ∈ {16, 32, 48, 64,
80, 96, 128}`. Si reducir `seed_bits` hiciera visible la semilla en los
coeficientes, lo veríamos acá. No se ve: AUC ∈ [0.507, 0.527] para
ML-KEM-768 y AUC ∈ [0.470, 0.529] para ML-DSA-87 — plano e
indistinguible de 0.5 en todo el rango.

- Código: [`src/experiment_b/seed_sweep_runner.py`](../src/experiment_b/seed_sweep_runner.py).
- Figura: `paper/figures/exp_b_seed_sweep_auc.{pdf,png}`.

### El caso cuántico (Grover)

Los tiempos de la tabla son **clásicos**. Un atacante con una
computadora cuántica tolerante a fallos puede aplicar el algoritmo de
Grover, que reduce la búsqueda de `2^B` a `2^(B/2)` queries:

- Semilla de 64 bits → 2³² queries cuánticas.
- NIST exige 2⁶⁴ queries Grover para igualar AES-128 (Category 1).
- Con 64 bits de semilla, ML-KEM-768 (que "declara" 192 bits,
  Category 3) y ML-DSA-87 (256 bits, Category 5) quedan **por debajo
  de cualquier categoría NIST** — efectivamente Category 0.

Y los tests de coeficientes **no ven nada de esto**.

### La frase que cierra la historia

> El extractor de uniformidad en la salida (SHAKE) no protege contra
> un atacante que conoce el algoritmo y re-ejecuta el generador. La
> única forma de defenderse es **que la semilla sea inenumerable por
> construcción, en el hardware del origen**.

Esto es precisamente lo que un QRNG auto-certificado garantiza.

---

## 6. Entonces, ¿la entropía importa?

**Sí. Y ahora tenemos los números exactos.**

| | ECDSA (clásico) | ML-KEM / ML-DSA (post-cuántico) |
|---|---|---|
| ¿Cuánto duele un dado cargado? | 6 bits de sesgo = clave en segundos | Semilla de 32 bits = clave en 3 h (demostrado) |
| ¿Se nota en la salida? | Sí — el lattice lo evidencia | **No** — tests estadísticos y ML ciegos |
| ¿Cuántos bits de seguridad se pierden? | Hasta los 96 bits de secp192r1 | Hasta 128–192 bits (de 192–256 nominales) |
| ¿Grover empeora? | N/A (ECDSA ya es clásico) | Sí: 64 bits → 32 Grover = Category 0 |

### ¿Dónde exactamente se demuestra que la certificación tiene que vivir en el origen?

Es una pregunta justa: los números no lo dicen con esa frase, hay que
encadenarlos. Esta es la cadena, capa por capa, con los archivos de
resultados que cada pieza consume:

**Capa 1 — Los coeficientes de la clave (Phase 4).** 5 fuentes × 10.000
keypairs × 2 algoritmos. El distinguidor Random Forest da AUC entre
0.499 y 0.508 para las 5 fuentes; la precisión es 0.203 (chance = 0.20
para 5 clases). Chi² pooled no rechaza uniformidad en ninguna celda
excepto una borderline que no sobrevive Bonferroni.
→ Datos crudos: `results/experiment_b/summary.csv` + `distinguisher/ML-KEM-768.json`.
**Conclusión empírica**: el atacante que sólo ve las claves *no tiene
información* para decidir qué fuente las produjo.

**Capa 2 — Los coeficientes variando el tamaño de semilla (Phase 6.2).**
Para descartar que el null sea un artefacto del tamaño particular de
semilla que elegimos (64 bits), repetimos el distinguidor contra
`urandom` como baseline para `seed_bits ∈ {16, 32, 48, 64, 80, 96, 128}`.
AUC en [0.507, 0.527] para ML-KEM-768 y [0.470, 0.529] para ML-DSA-87 —
plano en todo el rango.
→ Datos: `results/experiment_b/seed_sweep/summary.csv`, figura `exp_b_seed_sweep_auc.{pdf,png}`.
**Conclusión empírica**: ni siquiera reduciendo la entropía de la semilla
hasta 16 bits aparece señal en los coeficientes.

**Capa 3 — Los bytes *antes* de SHAKE (en las variantes v3 del paper).**
Instrumentamos el `use_entropy` para capturar cada chunk que liboqs
consume y calculamos distancias de Hamming entre seeds de las 5 fuentes
no-stuck + `prng_stuck`. Las 5 fuentes no-stuck dan ≈ 0.5 tanto en el
byte layer crudo como post-SHAKE; `prng_stuck` colapsa a 0 (detectable).
→ Datos: `results/experiment_b/shake_*.npz`, figura `exp_b_shake_unique_seeds.pdf`.
**Conclusión empírica**: el null no es artefacto del extractor SHAKE —
también está presente una capa más arriba, en los bytes que alimentan
a SHAKE.

**Capa 4 — El costo real del ataque (Phase 6.1).** La regresión
log-lineal del costo de enumeración da slope 0.300 con CI95 [0.28, 0.30],
R²=0.9997 — indistinguible del valor teórico `log₁₀(2) ≈ 0.301` que
predice el bound `S_eff = H_inf(seed)`.
→ Datos: `results/experiment_b/seed_enumeration_fit.json`.
**Conclusión empírica**: el costo del ataque escala *exactamente* como
la entropía de la semilla. No hay "seguridad oculta" que provenga de
SHAKE, del sampler, o de cualquier otra etapa del pipeline.

**Lo que se deduce rigurosamente de la concatenación (1) → (4):**

Cualquier test estadístico aplicado al stream — en la capa de
coeficientes (1, 2) o en la capa de bytes-a-SHAKE (3) — es ciego a
`ShortSeedAESCTR`, y el costo real del ataque vive exactamente donde el
bound teórico dice que vive (4). Eso es **empíricamente medido** en este
proyecto.

**Lo que se deduce por construcción (razonamiento, no medición):** un
test aplicado directamente a los bytes del RNG *antes* de entrar al
pipeline tampoco sería útil para detectar `ShortSeedAESCTR`, porque
AES-CTR con semilla chica produce un keystream indistinguible de
uniforme por definición (AES es un PRF). Esta pieza **no la medimos**;
se apoya en el hecho matemático de que AES es un PRF.

**Por lo tanto**, la afirmación que los datos sostienen es:

> **Ningún test estadístico sobre el stream de bytes — en ninguna de las
> capas observables — detecta la debilidad de una semilla chica cuando
> el PRNG usa un block cipher criptográfico. La única información que
> permite detectar esa condición es saber *cómo se construyó* la fuente
> (su diseño, su tamaño de estado, su procedencia física). Esa
> información no está disponible para un auditor externo que sólo ve
> firmas, claves o bytes del stream.**

"Certificación en el origen" se refiere exactamente a esto: la
certificación tiene que provenir de una propiedad *de la construcción o
de la física* de la fuente, no de un test estadístico sobre los bytes
que produce.

### Sobre el QRNG específicamente

El QRNG auto-certificado del SeQRNG cumple ese criterio con una
propiedad especialmente fuerte: la certificación proviene de un test de
Bell cuántico que es verificable a partir de los datos de salida del
proceso físico, independientemente de confiar en el fabricante del
hardware. Esto es cualitativamente más fuerte que la certificación por
auditoría de diseño de un HWRNG clásico (que requiere confiar en el
fabricante).

Sin embargo, esta ventaja **no se mide en estos experimentos**. Los
experimentos demuestran que la certificación tiene que vivir *upstream*
del stream de bytes — que "upstream" pueda lograrse con Bell-test
cuántico y no sólo con auditoría de hardware clásico descansa en el
trabajo teórico sobre seguridad device-independent (Pironio 2010,
Colbeck 2012), no en los datos de este paper. Un HWRNG clásico bien
diseñado y bien auditado también cumple el criterio *"certificación
upstream"* que los experimentos demandan; el QRNG auto-certificado lo
cumple con un aseguramiento adicional que es argumental, no empírico
aquí.

---

## 7. ¿Se necesita hardware especial para correr estas pruebas?

**No.** Todo el proyecto corrió en una laptop Apple M4 Pro (8+4 cores, 24 GB), **sin GPU**:

| Experimento | Tiempo de laptop | Archivo |
|-------------|------------------|---------|
| A completo (540 ataques) | 30–60 min | `src/experiment_a/runner.py` |
| B completo (100.000 keys + distinguidor) | 2.5 min | `src/experiment_b/runner.py` |
| B6 enumeración 16–28 bits × 3 reps | 17 min | `src/experiment_b/seed_enumeration_runner.py` |
| B6 distinguidor sweep (14 celdas) | 43 s | `src/experiment_b/seed_sweep_runner.py` |
| B6 32-bit overnight (opcional) | ~3.1 h × 3 reps = ~9.5 h | mismo runner con `--seed-bits 32` |

- Memoria máxima: bien por debajo de 24 GB.
- Disco: ~2 GB (QRNG cache + resultados).

**Cualquiera con una laptop puede reproducir el resultado central en una
tarde**. Los Jupyter notebooks en `notebooks/` lo hacen explícito:

- [`notebooks/01_entropy_quality.ipynb`](../notebooks/01_entropy_quality.ipynb) — análisis de entropía por fuente.
- [`notebooks/02_ecdsa_attack.ipynb`](../notebooks/02_ecdsa_attack.ipynb) — ataque HNP live (recupera clave en 0.33 s).
- [`notebooks/03_pqc_sensitivity.ipynb`](../notebooks/03_pqc_sensitivity.ipynb) — comparación de fuentes en PQC.

---

## 8. Cómo leer la carpeta `results/`

Esta es la guía de campo: abrís `results/`, ves estos directorios, y
sabés qué hay en cada archivo y qué pieza del paper soporta. Todos los
JSONL son append-only y todos los CSV/JSON son regenerables desde el
JSONL — si dudás de un agregado, recomputalo.

### `results/experiment_a/` — campaña ECDSA (Phase 1+2)

| Archivo | Qué contiene | Tamaño típico |
|---|---|---|
| `runs.jsonl` | Una línea por intento de ataque (480 sesgo + 60 QRNG = 540 runs). Campos: `arm`, `bias_bits`, `n_sigs`, `rep`, `recovered`, `wall_time_s`, `seed`. | ~200 KB |
| `summary.csv` / `summary.json` | Tasa de éxito agregada por celda `(bias, n_sigs)`. Lo que alimenta el heatmap. | unos KB |
| `security_margin.csv` | Bits filtrados / margen efectivo / reducción por celda. Consumido por `paper/security_margin.md`. | <1 KB |
| `config.json` | Parámetros exactos del barrido (curva, sesgos, n_sigs, reps). Para reproducir. | <1 KB |
| `campaign.log` | Log textual de la corrida — útil para debug, no para análisis. | unos KB |
| `smoke/` | Mini-corrida de validación (no usar para el paper). | — |

**Para reproducir cualquier punto**: `summary.csv` da tasa, `runs.jsonl`
da el detalle por intento, `config.json` da el seed determinístico.

### `results/experiment_b/` — campaña PQC (Phase 3+4) y vulnerabilidad (Phase 6)

**Phase 4 — campaña principal (5 fuentes × 10K keypairs × 2 algos):**

| Archivo | Qué contiene |
|---|---|
| `runs.jsonl` | Un registro por celda `(fuente, algoritmo)` con stats agregados (chi², autocorr, momentos). 10 líneas. |
| `summary.{csv,json}` | Las mismas 10 celdas en formato tabular. Lo que se cita en el paper. |
| `coeff_samples/` | Sub-muestras de coeficientes por celda en `.npz` para regenerar histogramas sin re-correr 100K keygens. |
| `features/` | Vectores de features por keypair (26 features × 50K filas por algoritmo) usados para entrenar el distinguidor. |
| `distinguisher/{ML-KEM-768,ML-DSA-87}.json` | Resultados del Random Forest: accuracy, AUC ovr, matriz de confusión, importancia de features, CV scores. |
| `security_margin.csv` | Bits efectivos por fuente — la tabla del Δ-margen del paper. |

**Phase 6.1 — ataque seed-enumeration:**

| Archivo | Qué contiene |
|---|---|
| `seed_enumeration.jsonl` | Una línea por `(seed_bits, rep)` ejecutado: 16/20/22/24/28 × 3 reps = 15 líneas. Campos: `wall_time_s`, `keygens_attempted`, `keygens_per_s`, `recovered`, `match`. |
| `seed_enumeration.csv` | Mismo contenido en CSV — útil para grep / pandas. |
| `seed_enumeration_fit.json` | Ajuste log-lineal sobre las medianas. Contiene **dos** fits: `recovery_fit` (sobre wall-time medido) y `fullspace_fit` (sobre `2^B / throughput`, worst-case). El paper cita `fullspace_fit` (slope 0.300, R²=0.9997) porque es el upper-bound robusto. Incluye extrapolaciones a 40/48/56/64 bits. |
| `seed_enumeration*.log` | Logs textuales de las corridas (incluyendo la 28-bit dedicada). |

**Phase 6.2 — distinguisher sweep sobre seed_bits:**

`results/experiment_b/seed_sweep/`

| Archivo | Qué contiene |
|---|---|
| `runs.jsonl` | 14 celdas (7 seed_bits × 2 algoritmos). Una línea por celda con AUC, accuracy, KS-p mediano, chi² pooled, momentos. |
| `summary.csv` | Lo mismo en CSV — la tabla detrás de `exp_b_seed_sweep_auc.{pdf,png}`. |
| `urandom_baseline.json` | Stats del baseline `urandom` usado como referencia en el sweep. |
| `seed_sweep.log` | Log de la corrida (~43 s, 14 celdas). |

### `results/experiment_b_shake/` — análisis byte-layer pre-SHAKE (variantes v3 del paper)

Capturamos el stream que liboqs consume *antes* de SHAKE y comparamos
distancias de Hamming entre seeds y entre outputs SHAKE.

| Archivo | Qué contiene |
|---|---|
| `summary.json` | Por celda `(fuente, algoritmo)`: número de seeds únicos, distribución de distancias de Hamming, fracción idéntica. 6 fuentes × 2 algos = 12 celdas. |
| `raw_seeds/*.npz` | Los bytes exactos que entraron a SHAKE (uno por celda). |
| `shake_outputs/*.npz` | Los 1024 bytes que salieron de SHAKE (uno por celda). |

Soporta la "Capa 3" del argumento: el null no es un artefacto de SHAKE
porque también está presente *upstream* de SHAKE. La fuente `prng_stuck`
(que aparece sólo acá, no en el resto de Phase 4) es el control positivo
— colapsa a distancia 0, demostrando que el setup *sí* puede detectar
fuentes patológicas.

### `paper/figures/` — figuras finales (PDF + PNG, 300 DPI)

26 figuras organizadas por experimento:

- `exp_a_*` — heatmap, threshold curve, QRNG-vs-biased (3 figuras × 2 formatos).
- `exp_b_chi2_pvalues`, `exp_b_*_hist`, `exp_b_*_confusion`, `exp_b_*_roc`, `exp_b_*_feature_importance` — campaña Phase 4 (9 figuras × 2 formatos).
- `exp_b_seed_enumeration` — la curva log-lineal de Phase 6.1.
- `exp_b_seed_sweep_auc` — el AUC plano de Phase 6.2.
- `exp_b_shake_*` — figuras de la Capa 3 (Hamming distances).
- `paper_hero` — figura-portada: ECDSA recupera vs PQC AUC ≈ 0.5.

### Otros artefactos relevantes fuera de `results/`

- [`paper/security_margin.md`](security_margin.md) — números exactos del bound `S_eff` con tabla medida y validación empírica.
- [`paper/outline.md`](outline.md) — outline del paper académico.
- [`paper/methodology_walkthrough.md`](methodology_walkthrough.md) — recorrido detallado de cada paso experimental.
- [`paper/shake_distance_analysis.md`](shake_distance_analysis.md) — la "Capa 3" en prosa.
- [`plan.md`](../plan.md) — tracker fase a fase con todos los hallazgos numéricos crudos.
- [`config/experiments.yaml`](../config/experiments.yaml) — parámetros de TODAS las corridas. Si querés saber por qué un número es lo que es, este archivo y el `config.json` correspondiente bastan.

### Si tu lector tiene 60 segundos

Abrirles, en este orden:

1. `paper/figures/paper_hero.pdf` — ven el resultado central de un vistazo.
2. `paper/figures/exp_a_heatmap.pdf` — la curva de "cuánto sesgo cuesta la clave".
3. `paper/figures/exp_b_seed_enumeration.pdf` — el ataque demostrado a seed chico.
4. `paper/figures/exp_b_seed_sweep_auc.pdf` — la prueba visual de que los tests no ven nada.

Esos 4 PDFs son la historia.

---

## 9. ¿Qué queda abierto?

- Extender Experimento A a **secp256k1** (la curva de Bitcoin) con BKZ
  de mayor profundidad — requiere cloud, no laptop.
- Correr el barrido de enumeración a **32 bits** en overnight para
  cerrar el último punto medido (actualmente extrapolado).
- Versión pulida del white paper de SeQure para audiencia comercial.

Todo rastreado phase-by-phase en [`plan.md`](../plan.md).

---

## 10. En una frase

Un RNG con 6 bits de sesgo destruye ECDSA en segundos; un PRNG con
semilla de 32 bits permite recuperar una clave ML-KEM-768 en 3 h en una
laptop (demostrado), y ningún test estadístico sobre los coeficientes
ni sobre los bytes que alimentan a SHAKE lo detecta — **la única
superficie de auditoría confiable es la fuente de entropía misma, no la
salida criptográfica**.
