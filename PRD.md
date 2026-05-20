# PRD: Demostración empírica del impacto de la calidad de entropía en algoritmos criptográficos clásicos y post-cuánticos

## Metadata
- **Proyecto**: SeQRNG Entropy Impact Research
- **Codename**: `entropy-matters`
- **Autor**: Lucho / SeQure Quantum Technology
- **Objetivo**: Paper publicable + white paper técnico SeQure
- **Stack**: Python 3.11+, API REST SeQRNG, fpylll, liboqs (from source), oqs-python, numpy/scipy
- **Fecha**: Abril 2026

---

## 1. Resumen ejecutivo

Este proyecto demuestra empíricamente que la calidad de la fuente de entropía tiene impacto medible y cuantificable en la seguridad de algoritmos criptográficos, tanto clásicos (ECDSA) como post-cuánticos (ML-KEM, ML-DSA). Se compara el comportamiento de estos algoritmos cuando usan entropía degradada (PRNG con sesgo inyectado) versus entropía cuántica certificada del SeQRNG.

El proyecto tiene dos experimentos principales:
- **Experimento A**: Recuperación de clave privada ECDSA mediante ataque de sesgo de nonce (Hidden Number Problem / lattice attack)
- **Experimento B**: Análisis estadístico de sensibilidad de ML-KEM-768 y ML-DSA-87 a degradación de entropía

### Tesis central

> "La entropía no es un commodity: su origen y calidad certificable determinan la resistencia real de los algoritmos criptográficos. La auto-certificación cuántica del SeQRNG provee una garantía que ningún PRNG puede ofrecer."

---

## 2. Restricciones de hardware

### 2.1 Entorno de desarrollo (laptop)
- CPU: cualquier x86_64 moderno
- RAM: 8-16 GB
- GPU: **no requerida** — ninguno de los dos experimentos usa GPU
- Disco: ~2 GB libres para datasets y resultados

### 2.2 Por qué NO se necesita GPU
- **Experimento A**: fpylll/BKZ es algoritmo CPU-only. El lattice más grande que construimos es ~500 dimensiones con BKZ block size 20-30. En 16GB RAM corre en segundos a minutos por instancia.
- **Experimento B**: generación de keypairs ML-KEM/ML-DSA y análisis estadístico (chi², KS, autocorrelación) son operaciones CPU ligeras. 10K keypairs se generan en <5 minutos.

### 2.3 Escalamiento (si es necesario)
- Para campañas masivas (>100K firmas, >50K keypairs): EC2 `c5.xlarge` (4 vCPU, 8GB RAM, ~$0.17/hr) o server del lab.
- NO se necesita GPU instance (p3, g4, etc.)
- El bottleneck es CPU time para BKZ reduction, no memoria ni GPU.

### 2.4 Estimaciones de tiempo de ejecución (en laptop)

| Operación | Tiempo estimado |
|-----------|----------------|
| 1000 firmas ECDSA secp256k1 | <1 seg |
| BKZ reduction dim=200, block=20 | 5-30 seg |
| BKZ reduction dim=500, block=25 | 2-10 min |
| 10K keypairs ML-KEM-768 | 3-5 min |
| 10K keypairs ML-DSA-87 | 3-5 min |
| Tests estadísticos sobre 10K muestras | <10 seg |
| Campaña completa Exp A (todos los parámetros) | 30-60 min |
| Campaña completa Exp B (todos los parámetros) | 15-30 min |

---

## 3. Antecedentes técnicos

### 3.1 El problema

La criptografía moderna asume acceso a una fuente de aleatoriedad perfecta. En la práctica:
- Los PRNGs son determinísticos (dado seed + algoritmo, la salida es predecible)
- Los RNGs clásicos no pueden certificar su entropía en tiempo real
- Pérdidas de entropía tan pequeñas como 0.5% por bit reducen la resistencia al brute-force en >3 órdenes de magnitud (White Paper SeQRNG)
- Con las llaves más largas de PQC, las consecuencias son aún más severas

### 3.2 Estado del arte

- **ECDSA nonce attacks**: Minerva (2019), Brumley et al. — 1-2 bits de sesgo en nonces permiten recuperar clave privada
- **QRNG + PQC**: Paper Quside/ICFO (2025) demostró integración de QRNG en TLS PQC (EaaS), pero NO analizó impacto de degradación de entropía en los algoritmos PQC
- **QRNG + OpenSSL**: Paper UC3M (2024) evaluó métodos de integración en OpenSSL, enfocado en rendimiento

### 3.3 Gap que llenamos

**Nadie ha publicado un análisis empírico del impacto de degradación de entropía en los algoritmos PQC finales de NIST (ML-KEM, ML-DSA).** Este es el diferenciador clave del paper.

---

## 4. Arquitectura del proyecto

```
entropy-matters/
├── CLAUDE.md                    # Context for Claude Code sessions
├── PRD.md                       # This file
├── plan.md                      # Phase execution tracker
├── requirements.txt
├── config/
│   ├── seqrng.yaml              # API endpoint, token
│   └── experiments.yaml         # Parámetros experimentales
├── src/
│   ├── entropy/
│   │   ├── __init__.py
│   │   ├── seqrng_client.py     # Client REST API del SeQRNG
│   │   ├── biased_rng.py        # PRNG con sesgo inyectable parametrizable
│   │   └── analyzer.py          # NIST tests, Shannon/min-entropy
│   ├── experiment_a/
│   │   ├── __init__.py
│   │   ├── ecdsa_signer.py      # Firmas ECDSA con entropy source pluggable
│   │   ├── hnp_attack.py        # HNP solver via fpylll/BKZ
│   │   └── runner.py            # Orquestador del experimento A
│   ├── experiment_b/
│   │   ├── __init__.py
│   │   ├── pqc_keygen.py        # Keygen ML-KEM/ML-DSA con entropy pluggable
│   │   ├── coeff_analyzer.py    # Análisis estadístico de coeficientes
│   │   ├── distinguisher.py     # Test de distinguibilidad
│   │   └── runner.py            # Orquestador del experimento B
│   └── common/
│       ├── __init__.py
│       ├── stats.py             # Funciones estadísticas compartidas
│       └── plotting.py          # Gráficos para paper (matplotlib)
├── results/
│   ├── experiment_a/
│   │   └── .gitkeep
│   └── experiment_b/
│       └── .gitkeep
├── notebooks/
│   ├── 01_entropy_quality.ipynb
│   ├── 02_ecdsa_attack.ipynb
│   └── 03_pqc_sensitivity.ipynb
├── scripts/
│   ├── install_liboqs.sh        # Build liboqs + oqs-python from source
│   └── fetch_qrng_dataset.sh   # Pre-fetch QRNG entropy for offline use
└── paper/
    ├── outline.md
    └── figures/
        └── .gitkeep
```

---

## 5. Experimento A: Ataque de sesgo de nonce ECDSA

### 5.1 Objetivo

Demostrar que sesgo en los nonces de ECDSA permite recuperar la clave privada, y que nonces generados con entropía QRNG son inmunes a este ataque.

### 5.2 Fundamento teórico

En ECDSA, cada firma (r, s) usa un nonce k aleatorio:
- s = k⁻¹(H(m) + x·r) mod n
- Si k tiene sesgo (bits más significativos predecibles), se filtra información parcial sobre x (clave privada)
- Esto se modela como un Hidden Number Problem (HNP), resolvible con lattice reduction (LLL/BKZ)

### 5.3 Diseño experimental

**Curva**: secp256k1 (Bitcoin — máxima relevancia práctica)

**Curva alternativa para validación rápida**: secp192r1 (lattice más pequeño, ideal para debug)

**Variable independiente**: nivel de sesgo en el nonce (bits MSB conocidos/fijados)
- 0 bits de sesgo (entropía QRNG — control)
- 2 bits de sesgo
- 4 bits de sesgo
- 6 bits de sesgo
- 8 bits de sesgo

**Variable dependiente**:
- ¿Se recuperó la clave privada? (bool)
- Número de firmas necesarias para recuperarla
- Tiempo de cómputo del ataque (segundos)

**Procedimiento**:
1. Generar clave privada ECDSA (x)
2. Para cada nivel de sesgo:
   a. Generar N firmas con nonces donde los MSBs están fijados (simulando sesgo)
   b. Construir la instancia del HNP como lattice problem
   c. Ejecutar LLL/BKZ reduction (fpylll)
   d. Verificar si el vector corto corresponde a x
3. Repetir con nonces generados por SeQRNG (0 sesgo medible)
4. Comparar resultados

**Parámetros de campaña**:
- Firmas por escenario: N ∈ {80, 100, 150, 200, 300, 500}
- Repeticiones por configuración: 20 (significancia estadística)
- BKZ block size: 20 (escalar a 25-30 si no converge)
- Mensajes: SHA-256 de strings aleatorios

### 5.4 Métricas

- Tasa de éxito del ataque (%) por nivel de sesgo y N
- Firmas mínimas para éxito >80%
- Heatmap: sesgo × N → tasa de éxito
- Comparación directa: línea QRNG siempre en 0% de éxito

### 5.5 Resultado esperado

- Con 4+ bits de sesgo y ~200 firmas: recuperación de clave en secp256k1
- Con 8 bits de sesgo: ~80-100 firmas bastan
- Con entropía QRNG: ataque falla al 100% incluso con 10K firmas

---

## 6. Experimento B: Sensibilidad de ML-KEM/ML-DSA a degradación de entropía

### 6.1 Objetivo

Analizar si la degradación de la fuente de entropía produce artefactos estadísticos detectables en las llaves generadas por ML-KEM-768 y ML-DSA-87.

### 6.2 Fundamento teórico

**ML-KEM (Kyber)**:
- Keygen usa CBD (Centered Binomial Distribution) para muestrear coeficientes secretos
- CBD requiere bytes aleatorios de alta calidad como input a SHAKE
- Entropía baja → distribución se desvía de CBD teórica → espacio de búsqueda reducido

**ML-DSA (Dilithium)**:
- Usa rejection sampling para vectores secretos con coeficientes en [-η, η]
- Entropía degradada podría crear correlaciones entre coeficientes

### 6.3 Diseño experimental

**Algoritmos**: ML-KEM-768, ML-DSA-87 (via liboqs compilado from source)

**Variable independiente**: calidad de entropía

| Fuente | Descripción | Entropía esperada |
|--------|-------------|-------------------|
| QRNG | SeQRNG API (control gold standard) | ~1.0 bit/bit |
| urandom | /dev/urandom Linux estándar | ~1.0 bit/bit |
| PRNG-short | AES-CTR con seed de 64 bits (corto) | reducida |
| PRNG-biased | Bytes con distribución no uniforme (P(0)=0.55) | ~0.99 bit/bit |
| PRNG-fixed | Seed fijo, sin reseeding (worst case) | determinístico |

**Integración con liboqs — enfoque elegido: Custom RNG callback**

liboqs permite registrar una función custom de RNG via `OQS_randombytes_custom_algorithm()`. Esto evita parchear source code. Se implementa un wrapper en C que liboqs llama, y ese wrapper lee bytes de nuestra fuente Python (via shared memory o pipe).

Alternativa más simple: generar los bytes random previamente, escribirlos a un archivo, y hacer que el custom RNG los lea secuencialmente. Es determinístico y reproducible.

**Procedimiento**:
1. Para cada fuente de entropía: generar N=10,000 keypairs
2. Extraer coeficientes del polinomio/vector secreto
3. Tests estadísticos:
   - Chi-cuadrado vs distribución teórica (CBD para ML-KEM, uniforme[-η,η] para ML-DSA)
   - Kolmogorov-Smirnov
   - Autocorrelación lag 1-10
   - Min-entropía
4. Distinguisher: clasificador estadístico (random forest) que intenta distinguir fuente de entropía dado un set de coeficientes

### 6.4 Métricas

- p-value de chi-cuadrado (>0.05 = indistinguible de distribución ideal)
- Autocorrelación máxima (>0.01 = correlación detectable)
- AUC del distinguisher (0.5 = no distingue, >0.8 = distingue claramente)
- Min-entropía efectiva de coeficientes

### 6.5 Resultado esperado

- QRNG y /dev/urandom: indistinguibles de distribución teórica (p > 0.05, AUC ~0.5)
- PRNG-biased: desviaciones detectables en chi², AUC ~0.7-0.8
- PRNG-fixed: claramente distinguible, AUC >0.95

---

## 7. Plan de fases

### Phase 0: Setup e infraestructura (1-2 horas)
- [ ] Crear estructura del proyecto completa
- [ ] Implementar `seqrng_client.py` — probar conexión y obtener muestras
- [ ] Implementar `biased_rng.py` — PRNG con niveles de sesgo parametrizables
- [ ] Implementar `analyzer.py` — tests básicos de entropía (Shannon, chi², frecuencia)
- [ ] Crear `requirements.txt` e instalar dependencias base
- [ ] Ejecutar script `fetch_qrng_dataset.sh` para cachear ~100 MB de entropía QRNG

**Entregable**: proyecto funcional, SeQRNG conectado, PRNG biased operativo

### Phase 1: Experimento A core (2-3 horas)
- [ ] Implementar `ecdsa_signer.py` — firma ECDSA con entropy source pluggable
- [ ] Implementar `hnp_attack.py` — HNP solver con fpylll (LLL + BKZ)
- [ ] Test: ataque con nonces 100% conocidos → debe recuperar clave
- [ ] Test: ataque con nonces QRNG perfectos → debe fallar
- [ ] Test: ataque con 8 bits de sesgo, 100 firmas → debe funcionar

**Entregable**: ataque HNP funcional end-to-end

### Phase 2: Experimento A campaña (1-2 horas)
- [ ] Implementar `runner.py` — barrido de parámetros (sesgo × firmas × repeticiones)
- [ ] Ejecutar campaña completa (~30-60 min en laptop)
- [ ] Generar gráficos: heatmap, curva de éxito, comparación QRNG
- [ ] Guardar resultados en `results/experiment_a/`

**Entregable**: resultados y gráficos completos del Experimento A

### Phase 3: Build liboqs + Experimento B core (3-4 horas)
- [ ] Script `install_liboqs.sh`: compilar liboqs from source con custom RNG hook
- [ ] Verificar que oqs-python funciona con la build custom
- [ ] Implementar `pqc_keygen.py` — generar keypairs con entropy source pluggable
- [ ] Implementar `coeff_analyzer.py` — extracción y análisis de coeficientes
- [ ] Test: generar 100 keypairs ML-KEM-768, verificar distribución CBD correcta
- [ ] Test: generar 100 keypairs ML-DSA-87, verificar distribución uniforme

**Entregable**: pipeline de keygen PQC con entropía pluggable + análisis básico

### Phase 4: Experimento B campaña (1-2 horas)
- [ ] Implementar `distinguisher.py` — random forest classifier
- [ ] Ejecutar campaña: 5 fuentes × 10K keypairs × 2 algoritmos
- [ ] Tests estadísticos completos (chi², KS, autocorrelación)
- [ ] Entrenar y evaluar distinguisher (train/test split 70/30)
- [ ] Generar gráficos: distribuciones, correlación, ROC curves
- [ ] Guardar resultados en `results/experiment_b/`

**Entregable**: resultados y gráficos completos del Experimento B

### Phase 5: Paper prep (2-3 horas)
- [ ] Consolidar figuras finales (matplotlib, publication quality)
- [ ] Calcular security margin reduction teórica
- [ ] Redactar paper outline con abstract y conclusiones
- [ ] Jupyter notebooks limpios para reproducibilidad

**Entregable**: material listo para paper draft

**Total estimado: 10-16 horas de desarrollo**

---

## 8. Acceso al SeQRNG

### 8.1 Configuración

```yaml
# config/seqrng.yaml
endpoint: "https://<SEQRNG_IP>"
token: "<USER_TOKEN>"  # NUNCA commitear — usar variable de entorno
verify_ssl: true
timeout: 30

# Parámetros de prefetch
prefetch:
  output_type: "base64"
  package_size: 1024      # 1KB por paquete
  package_total: 100000   # 100K paquetes = ~100MB
  cache_dir: "data/qrng_cache/"
```

### 8.2 Estrategia de datos

Pre-generar y cachear toda la entropía QRNG necesaria al inicio. Esto permite:
- Trabajar offline
- Reproducibilidad exacta
- No depender de latencia de red durante experimentos

Volumen total: ~100 MB (~2 min de generación a 3 Mbps)

---

## 9. Dependencias técnicas

### 9.1 Python packages (requirements.txt)

```
# Core crypto
ecdsa>=0.18.0
pycryptodome>=3.20
fpylll>=0.6.0

# PQC (built from source, not pip)
# liboqs-python se instala via scripts/install_liboqs.sh

# Data & stats
numpy>=1.24
scipy>=1.12
scikit-learn>=1.4
pandas>=2.1

# Visualization
matplotlib>=3.8
seaborn>=0.13

# API & config
requests>=2.31
pyyaml>=6.0

# Notebooks
jupyter>=1.0
```

### 9.2 System dependencies (para liboqs)

```bash
# Ubuntu/Debian
sudo apt-get install -y cmake gcc g++ libssl-dev python3-dev ninja-build

# macOS
brew install cmake openssl ninja
```

---

## 10. Riesgos y mitigaciones

| Riesgo | Impacto | Prob. | Mitigación |
|--------|---------|-------|------------|
| fpylll no converge en secp256k1 con pocos bits de sesgo | Alto | Media | Empezar con secp192r1 para validar, luego escalar. Ajustar BKZ block size. |
| liboqs custom RNG hook no es trivial | Alto | Media | Alternativa: pre-generar random bytes a archivo, leer secuencialmente. |
| Resultados Exp B no muestran diferencia significativa | Medio | Baja | Probar degradación más extrema. Aumentar N. El resultado negativo también es publicable. |
| SeQRNG endpoint no accesible | Bajo | Baja | Dataset pre-cacheado. Trabajar offline. |
| Tiempo de BKZ excede lo razonable en laptop | Bajo | Baja | Reducir dimensión del lattice, usar LLL en vez de BKZ. |

---

## 11. Títulos tentativos para paper

**Opción A (broad)**:
> "When Entropy Fails: Empirical Analysis of Randomness Quality Impact on Classical and Post-Quantum Cryptographic Algorithms"

**Opción B (specific)**:
> "Quantifying the Entropy Threshold: ECDSA Nonce Bias Attacks and ML-KEM/ML-DSA Sensitivity to Degraded Randomness Sources"

**Opción C (QRNG-focused)**:
> "Beyond Trust: How Self-Certifying Quantum Entropy Protects Both Classical and Post-Quantum Cryptography"

---

## 12. Definición de éxito

### MVP (White Paper SeQure)
- [ ] Exp A: recuperar clave ECDSA con sesgo ≥4 bits
- [ ] Exp B: desviación estadística detectable con entropía degradada
- [ ] Gráficos claros para ambos experimentos

### Paper
- [ ] Cuantificación del security margin reduction en ML-KEM/ML-DSA
- [ ] Distinguisher con AUC > 0.8 para entropía degradada
- [ ] Draft completo con abstract, resultados, conclusiones

### Stretch
- [ ] Extensión a ML-KEM-512 y ML-KEM-1024
- [ ] Demo interactiva web del ataque ECDSA
