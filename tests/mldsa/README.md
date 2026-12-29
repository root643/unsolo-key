# ML-DSA-44 experimental (issue #2)

> **Estado:** rama `experimental/mldsa`, **solo investigación / test**.
> No es producción, no está integrada en CTAP2/WebAuthn y el binario que se
> construye con `MLDSA_EXP=1` **no se debe distribuir** (expone el comando
> vendor CTAPHID `0xC1`, no estándar). La rama parte de `v1.0.1` (`2b01a92`) y
> deja intactos los flujos ES256 de producción.

## Resumen

Se investigó y se probó en hardware una implementación experimental de
**ML-DSA-44** (FIPS 204) para el CH32X035 usando
**[pq-code-package/mldsa-native](https://github.com/pq-code-package/mldsa-native)**.
El resultado es una prueba de viabilidad: ML-DSA-44 compila, cabe en el MCU y
completa keygen → sign → verify → rechazo de firma alterada en la devboard,
alimentado por el RNG health-checked de v1.0.1. Todavía **no** es una credencial
WebAuthn utilizable.

Lo que se hizo, en orden:

1. Estudio de viabilidad y elección de parámetro: ML-DSA-44 es el único de los
   tres parámetros de FIPS 204 que cabe en 62 KB de flash / 20 KB de RAM.
2. Vendorizado del subconjunto necesario de `mldsa-native` v2.1.0 en
   `third_party/mldsa-native/`.
3. Módulo experimental `usb_hid_fido2/mldsa_exp.{c,h}` con wrappers de
   keygen/sign/verify, `randombytes()` conectado a `rng_bytes()` y un selftest.
4. Integración en el build solo con `MLDSA_EXP=1` y comando vendor de test
   `0xC1` en `main.c`.
5. Medición de flash/RAM/stack y compilación de ML-DSA-65 y ML-DSA-87 para
   comparar (no caben en el CH32X035).
6. Prueba en la devboard CH32X035 con el electrodo PA2 tocado y al aire.
7. Documentación de resultados, límites y siguientes pasos.

## Repositorio upstream utilizado

- **Repositorio:** [pq-code-package/mldsa-native](https://github.com/pq-code-package/mldsa-native)
- **Versión:** `v2.1.0` (commit `c9999d7`)
- **Licencia:** Apache-2.0 OR ISC OR MIT
  (`third_party/mldsa-native/LICENSE`, también `LICENSE` en la raíz del repo)
- **Qué se vendorizó:** el núcleo C `mldsa/` (`mldsa_native.c`,
  `mldsa_native.h`, `mldsa_native_config.h`, `mldsa_native_asm.S`, `src/`,
  `README.md`) y la licencia. Se quitaron los backends nativos para
  aarch64/x86_64/armv81m y se dejaron **C portable + RV32IM**. El detalle está
  en `third_party/mldsa-native/UPSTREAM`.
- **Qué es propio de unsolo-key:** los wrappers `mldsa_exp.{c,h}`, el puente
  `randombytes()` → `rng_bytes()`, la integración en Makefile/`main.c`, el
  selftest, el script de test y esta documentación. La implementación
  criptográfica de ML-DSA es de `mldsa-native`.

## Cambios en la rama

| Archivo | Qué hace |
|---|---|
| `third_party/mldsa-native/` | Subconjunto vendorizado de `mldsa-native` v2.1.0 (ver arriba). |
| `usb_hid_fido2/mldsa_exp.h` / `.c` | API experimental y selftest ML-DSA-44. |
| `usb_hid_fido2/Makefile` | Con `MLDSA_EXP=1` agrega defines, include y fuentes; sin el flag el build queda igual que v1.0.1. |
| `usb_hid_fido2/main.c` | Bajo `#ifdef MLDSA_EXP_MODE`, atiende el comando vendor `0xC1`. |
| `tests/mldsa/mldsa_exp_test.py` | Cliente host que envía `0xC1` y muestra estado y tiempos. |

### API y configuración

`mldsa_exp.h` expone:

```c
int mldsa_exp_keypair(uint8_t *pk, uint8_t *sk);
int mldsa_exp_sign(uint8_t *sig, const uint8_t *msg, size_t msg_len,
                   const uint8_t *ctx, size_t ctx_len, const uint8_t *sk);
int mldsa_exp_verify(const uint8_t *sig, const uint8_t *msg, size_t msg_len,
                     const uint8_t *ctx, size_t ctx_len, const uint8_t *pk);
int mldsa_exp_selftest(uint32_t cycles[4]);
```

Tamaños ML-DSA-44: `pk = 1312 B`, `sk = 2560 B`, `sig = 2420 B`, semilla `32 B`.

Flags con `MLDSA_EXP=1`:

```
-DMLDSA_EXP_MODE
-DMLD_CONFIG_PARAMETER_SET=44
-DMLD_CONFIG_NAMESPACE_PREFIX=mldsa
-DMLD_CONFIG_REDUCE_RAM
-DMLD_CONFIG_USE_NATIVE_BACKEND_ARITH
-I../third_party/mldsa-native/mldsa
```

`randombytes()` de `mldsa-native` se implementa así: devuelve `0` si
`rng_bytes()` tuvo éxito (que devuelve `1`) y `-1` si falla. Si el RNG falla
(health check del ADC, etc.), la operación ML-DSA devuelve `MLD_ERR_RNG_FAIL`
y no se produce clave. El selftest usa una clave efímera, guarda pk/sk/sig en
buffers estáticos (no en stack) y borra el material sensible con `memset`.

El comando `0xC1` del selftest responde 17 bytes:
`[status u8][ciclos u32 LE × 4]` = keygen+seed, sign, verify y verify de firma
alterada. Códigos de estado del selftest:

| Status | Significado |
|---:|---|
| 0 | OK: keygen, sign, verify y rechazo de firma alterada |
| 1 | Fallo en keygen+seed (incluye fallo del RNG/health check) |
| 2 | Fallo en sign (incluye `randombytes()`) |
| 3 | Fallo al re-derivar la clave pública desde la semilla |
| 4 | Fallo en verify de una firma válida |
| 5 | La firma alterada fue aceptada (no debería ocurrir) |

## Recursos en el CH32X035

Toolchain: `riscv-none-elf-gcc` 15.2.0, `-Os -flto`, flags de `ch32fun`.
Build limpio:

| Build | Flash | RAM estática | Stack libre (de 20 KB) |
|---|---:|---:|---:|
| v1.0.1 (mismo toolchain) | 28.956 B / 62 KB | 3.780 B / 20 KB | 16.700 B |
| v1.0.1 + `MLDSA_EXP=1` | **45.208 B / 62 KB (71,21 %)** | **8.792 B / 20 KB (42,93 %)** | **11.688 B** |

El binario publicado de v1.0.1 mide 29.392 B porque se compiló con un GCC
anterior; el delta de agregar ML-DSA-44 con el mismo toolchain es
**+16.252 B de flash** y **+5.012 B de RAM estática**.

Uso de stack (`-fstack-usage`, frames estáticos, sin contar llamados):

| Función | Stack |
|---|---:|
| `mldsa_signature` | **9.904 B** |
| `mldsa_verify_internal` + `mldsa_verify` | 9.264 + 384 = 9.648 B |
| `mldsa_keypair_internal` | 7.552 B |
| `regen_pk_into_keybuf` (temporal de pk) | 1.328 B |
| `mldsa_poly_uniform_eta_4x` | 1.968 B |
| frame de interrupción USB | 96 B |

`mldsa_signature` es el peor caso: ~9,9 KB + frames del llamador/RNG dejan
~1,5 KB de margen sobre los 11,7 KB libres. Por eso el selftest evita tener
pk, sk y sig a la vez en el stack.

## Resultado en hardware (devboard CH32X035, `MLDSA_EXP=1`)

Binario probado: 45.208 B, SHA-256
`F2348D59F4F3E8BAB3CFC28AA254C69C65456B4CB6BB652D08FEDDE24C10D008`.

- **PA2 tocado** (el health check del RNG pasa): `status 0` — keygen, sign,
  verify y rechazo de firma alterada correctos.
- **PA2 al aire**: `status 1` en keygen — `rng_bytes()` falla cerrado y no se
  genera ninguna clave.
- El selftest usa una clave efímera y no escribe en flash.

Tiempos medidos. **SysTick = HCLK/8 = 6 MHz** (HCLK 48 MHz; ch32fun deja
`FUNCONF_SYSTICK_USE_HCLK` sin definir, así que el contador no corre a 48 MHz):

| Paso | Run 1 (RNG frío) | Run 2 (DRBG ya sembrado) |
|---|---:|---:|
| keygen + seed | 3.096.911 ticks (~0,516 s) | 957.577 ticks (~0,160 s) |
| sign (randomizada) | 2.319.050 ticks (~0,387 s) | 7.874.684 ticks (~1,312 s) |
| verify | 926.137 ticks (~0,154 s) | 926.165 ticks (~0,154 s) |
| verify firma alterada | 926.143 ticks (~0,154 s) | 926.156 ticks (~0,154 s) |

La primera corrida incluye la primera llamada a `rng_bytes()`, que recolecta
4096 muestras ADC del health check e instancia el HMAC-DRBG; no es keygen puro.
La segunda corrida ya tiene el DRBG sembrado, por lo que keygen+seed se acerca
al costo real de ML-DSA keygen. `sign` varía porque ML-DSA usa rejection
sampling; `verify` es estable.

## Por qué solo ML-DSA-44 (y no 65 u 87)

Se compilaron los tres parámetros con los mismos flags y
`MLD_CONFIG_REDUCE_RAM`. El código ocupa casi lo mismo (el flash **no** es el
límite); el límite es RAM/stack:

| | ML-DSA-44 | ML-DSA-65 | ML-DSA-87 |
|---|---:|---:|---:|
| pk / sk / sig | 1.312 / 2.560 / 2.420 B | 1.952 / 4.032 / 3.309 B | 2.592 / 4.896 / 4.627 B |
| Código `mldsa-native` (C + asm) | ~19,9 KB | ~19,4 KB | ~19,8 KB |
| Stack de `sign` | 9.904 B | 11.568 B | 13.872 B |
| Stack de `verify` | 9.264 B | 10.288 B | 12.608 B |
| Buffers estáticos necesarios | 5.012 B | 7.373 B | 9.555 B |
| Stack libre de 20 KB | 11.688 B | 9.327 B | 7.145 B |
| Veredicto en CH32X035 | **cabe (justo)** | **no cabe** | **no cabe** |

- **ML-DSA-65**: `sign` necesita 11.568 B de frame y `verify` 10.288 B, por
  encima de los 9.327 B de stack libre (y faltan los frames anidados). Queda
  corto por ~2–4 KB. En teoría se podría mover parte del estado a RAM externa
  por SPI o usar un MCU con más SRAM, pero no es viable en esta placa tal cual.
- **ML-DSA-87**: `sign` necesita 13.872 B frente a 7.145 B libres; faltan
  ~6–7 KB o más. No es realista en el CH32X035 ni siquiera con buffers
  externos; requiere otro MCU.

## Notas de seguridad

- **NIST:** FIPS 204 (agosto 2024) estandariza ML-DSA-44/65/87; ML-DSA-44 es
  categoría 2 (~128 bits clásicos), 65 es categoría 3 y 87 categoría 5. NIST
  IR 8547 (final, octubre 2026) incluye ML-DSA como firma aprobada para la
  transición PQC (criptografía clásica *deprecated* después de 2030 y
  *disallowed* después de 2035).
- **FIPS 204 y el RBG:** FIPS 204 rebaja la categoría de ML-DSA-44 de 2 a 1 si
  se usa un RBG aprobado con menos de 192 bits de seguridad. El RNG de esta
  placa es un HMAC-DRBG sembrado con ADC/health checks, **no** un RBG aprobado
  FIPS; la estimación SP 800-90B con el dedo en PA2 (~5,18 bits/muestra en la
  devboard) es una estimación estadística, no una certificación. No se debe
  afirmar que este montaje es “FIPS 204 categoría 2 certificado”.
- **CNSA 2.0:** para sistemas de seguridad nacional de EE. UU. se exige
  ML-DSA-87, no ML-DSA-44.
- **Implementación:** `mldsa-native` v2.1.0 es relativamente nuevo; aquí solo
  se validó funcionamiento, no hay auditoría de canales laterales, fallos
  inyectados ni revisión de tiempo constante. El signing de ML-DSA tiene
  rejection sampling (tiempo variable). La protección contra lectura de flash
  (`minichlink -P`) sigue siendo necesaria en producción.
- **No es post-cuántico de extremo a extremo:** en WebAuthn/CTAP2 el PIN/UV
  sigue usando ECDH P-256; ML-DSA-44 protege la firma de la credencial, no el
  acuerdo de claves del PIN.

## Estado WebAuthn / CTAP2 (lo que falta)

Esto **no** es todavía una credencial WebAuthn:

- No está conectado a `authenticatorGetInfo`, `makeCredential` ni
  `getAssertion`; el único punto de entrada es el comando vendor de test
  `0xC1`.
- **Estándares:** ML-DSA-44 es COSE `-48` (RFC 9964, mayo 2026; `-49`/`-50`
  para 65/87). WebAuthn Level 3 es agnóstico al algoritmo (el RP lista los
  algoritmos en `pubKeyCredParams`), pero CTAP 2.3 (febrero 2026) no menciona
  ML-DSA/PQC y los navegadores/OS aún no lo soportan de forma general. Los
  requisitos de servidor FIDO v2.3 (borrador) listan ML-DSA-44/65/87 como
  *Recommended*.
- **Transporte:** la respuesta CTAP actual está limitada a ~1024 B; una firma
  ML-DSA-44 ocupa 2.420 B y una clave pública 1.312 B. CTAPHID permite
  mensajes más grandes, pero hay que rediseñar buffers/framing del firmware y
  vigilar el margen de stack.
- **Almacenamiento:** los slots residentes son de 256 B; habría que guardar la
  semilla de 32 B y derivar sk/pk bajo demanda, o definir un formato nuevo.
  La clave privada ML-DSA-44 completa mide 2.560 B.
- **Atestación y certificación:** no implementadas; no hay certificación FIDO
  para ML-DSA todavía.

## Siguientes pasos posibles

1. Prueba CTAP2 experimental (`getInfo`, `makeCredential`, `getAssertion` con
   `alg = -48`) usando un cliente `python-fido2` directo por USB HID, sin
   esperar a que los navegadores lo soporten, y verificación ML-DSA en el host.
2. Almacenamiento por semilla de 32 B y ampliación de respuesta/chunking.
3. Revisión de canales laterales/fallos, zeroización y protección de flash.
4. Seguir el soporte de CTAP/WebAuthn/navegadores; para ML-DSA-65/87 haría
   falta un MCU con más SRAM o RAM externa.

## Cómo probar

```powershell
# Compilar el firmware de test (nunca distribuir este binario)
cd usb_hid_fido2
make build MLDSA_EXP=1

# Flashear (según la placa: minichlink / wlink / WCHISPTool)
..\ch32fun\minichlink\minichlink.exe -w main.bin 0x08000000 -b

# En una consola elevada (Windows restringe la página HID FIDO):
$env:PYTHONPATH = "..\..\.tools\pydeps"
python ..\tests\mldsa\mldsa_exp_test.py
```

Con PA2 tocado se espera `status 0` y los cuatro tiempos; con PA2 al aire,
`status 1`. Después de probar, volver a flashear el firmware v1.0.1 de
producción.
