# Respaldo impreso en 3D para la PCB-USB CH32X035F8U6

Pieza imprimible que se pega en la **cara inferior** de la PCB (el plano GND
enmascarado, sin componentes) para darle grosor de USB normal. No toca ni tapa
los dedos dorados, que están en la cara superior.

![Respaldo impreso en 3D (variante cuerpo) pegado a la PCB](../../docs/images/back-3d.jpg)

## Dos variantes, un mismo SCAD

| Variante | Archivo STL | Qué es | Espesor total con PCB 1,6 + cinta 0,05 |
|---|---|---|---|
| **Lengüeta** | `lengueta_usb_t040.stl` | Solo la zona que entra en el puerto (12,10 × 11,64 mm) | **≈ 2,05 mm** (t = 0,40) |
| **Cuerpo** | `cuerpo_usb_t040.stl` | Base fina en toda la cara inferior + **empuñadura trasera** de 2,80 mm | **≈ 2,05 mm** en la inserción · **≈ 4,45 mm** en la empuñadura |

- La **lengüeta** es la opción mínima y segura: replica la lengua de ~2,0 mm de
  un USB-A (válido 1,9–2,2 mm). No llega a la parte trasera de la PCB.
- El **cuerpo** añade una empuñadura gruesa (objetivo 4,5 mm, como la carcasa
  de un pendrive) para que la placa no quede tan fina al manipularla. La
  empuñadura completa empieza a **13,58 mm de la punta** (fuera del puerto en
  un USB-A estándar), con una transición en rampa de 1,3 mm entre 13,50 y
  12,20 mm. Conserva abierta la ranura pasante real de la PCB
  (X 4,70–8,00 · Y −11,81 a −10,80).
- Ambas variantes tienen una **rampa delantera de 0,80 mm** que baja de `t` a
  0,18 mm en la punta para facilitar la entrada.

> **Pendiente de validar en un puerto real.** La lengüeta simple es la que
> menos riesgo tiene; el cuerpo puede chocar con el marco de algunos puertos.
> Si choca, usar la variante lengüeta o lijar la transición (la empuñadura no
> debe entrar en el puerto).

## Archivos

| Archivo | Descripción |
|---|---|
| `lengueta_usb.scad` | Fuente paramétrica (OpenSCAD). `modo_cuerpo=false` → lengüeta; `true` → cuerpo. |
| `lengueta_usb_t030/t040/t050/t060.stl` | Variante lengüeta con t = 0,30 / 0,40 / 0,50 / 0,60 mm. |
| `cuerpo_usb_t040/t050/t060.stl` | Variante cuerpo con t = 0,40 / 0,50 / 0,60 mm y tb = 2,80 mm. |
| `plano_lengueta.png` | Plano acotado, secciones longitudinales y tabla de espesores. |
| `vista_piezas_3d.png` | Vista 3D de las dos variantes. |
| `montaje_3d.png` | PCB + respaldo montado (cara superior y cara inferior). |
| `preview_lengueta.py` | Genera las tres imágenes anteriores y comprueba los STL (`python preview_lengueta.py`). |
| `gcode/kit_prueba_ajuste.gcode` | **G-code Ender 3 recomendado**: placa con las 4 piezas de prueba (lengüeta y cuerpo, t = 0,40 y 0,50). |
| `gcode/lengueta_usb_t0xx.gcode`, `gcode/cuerpo_usb_t0xx.gcode` | G-code Ender 3 de cada STL individual. |
| `kit_prueba_ajuste.stl` | Placa de 4 piezas (STL combinado) usada para generar el kit. |
| `ender3_pla.ini` + `slice_ender3.py` | Configuración de PrusaSlicer (perfil Ender 3 + PLA) y script que (re)genera y verifica todos los G-code. |

Los STL están en **mm** y **ya orientados para imprimir**: la cara Z = 0 va
sobre la cama y es la que después se pega a la PCB.

## Cómo elegir el espesor `t`

La PCB supone **1,60 mm** de espesor (no consta en los Gerbers: medir con
calibre). Con cinta de doble cara ultrafina (~0,05 mm):

| `t` | Total con PCB 1,6 + cinta | Uso |
|---|---|---|
| 0,30 | 1,95 mm | si la PCB midiera ~1,55 mm o el puerto va más apretado |
| **0,40** | **2,05 mm** | **candidato principal** para 1,60 mm |
| 0,50 | 2,15 mm | si queda flojo con 0,40 |
| 0,60 | 2,25 mm | si queda muy flojo |

Fórmulas si la PCB no mide 1,60 mm:

```
t  = 2,05 − e_PCB − cinta        (inserción; o 2,0–2,15 según pruebes)
tb = 4,45 − e_PCB − cinta        (empuñadura del cuerpo)
```

Reexportar con OpenSCAD (`openscad.com` en el `PATH`, o indicando la ruta al
ejecutable):

```powershell
openscad.com -o lengueta_usb_t040.stl -D t=0.40 lengueta_usb.scad
openscad.com -o cuerpo_usb_t040.stl -D t=0.40 -D modo_cuerpo=true -D tb=2.80 lengueta_usb.scad
```

## Impresión

- Material: **PLA** (o PLA+); PETG también sirve. Boquilla 0,4 mm.
- Altura de capa **0,10 mm** (las piezas tienen 0,30–2,80 mm).
- **100 % relleno** (o 100 % paredes equivalentes); la lengüeta fina sale
  maciza y resistente.
- **Sin soportes**. **Brim 3–5 mm** (la lengüeta es fina y ancha, ayuda a que
  no se despegue en las esquinas).
- Orientación: tal cual el STL, cara plana Z = 0 en la cama.
- Enfriamiento normal. Si se imprimen varias, dejar separación de ≥ 5 mm.
- Comprobar que la cara Z = 0 está limpia y plana (sin rebabas): es la cara
  que va contra la PCB. Pasar un papel de lija fino sobre la cama de impresión
  si hiciera falta.

## G-code listo para Ender 3 (PLA)

Cortado con **PrusaSlicer 2.9.8** (perfil *Creality Ender-3 (0.4 mm nozzle)*,
*0.10 mm HIGHDETAIL (0.4 mm nozzle)* + *Generic PLA*), boquilla 0,4 mm, PLA
1,75 mm, firmware Marlin (válido para Ender 3 / Pro / V2 stock). Todos los
G-code están en `gcode/` y pasan la verificación automática de `slice_ender3.py`
(8/8 OK).

**Para probar el ajuste, imprimir primero `gcode/kit_prueba_ajuste.gcode`**:
lleva 4 piezas en una sola placa, centradas y separadas:

| Fila (Y) | Izquierda | Derecha |
|---|---|---|
| arriba | lengüeta t = 0,40 | cuerpo t = 0,40 |
| abajo | lengüeta t = 0,50 | cuerpo t = 0,50 |

| G-code | Altura | Capas | PLA | Tiempo estimado |
|---|---|---|---|---|
| **`kit_prueba_ajuste.gcode`** | 2,80 mm (manda el cuerpo) | 27 | 1,36 g | ~19 min |
| `lengueta_usb_t030.gcode` | 0,30 mm | 2 | 0,19 g | ~2 min 16 s |
| `lengueta_usb_t040.gcode` | 0,40 mm | 3 | 0,21 g | ~2 min 37 s |
| `lengueta_usb_t050.gcode` | 0,50 mm | 4 | 0,22 g | ~2 min 59 s |
| `lengueta_usb_t060.gcode` | 0,60 mm | 5 | 0,24 g | ~3 min 21 s |
| `cuerpo_usb_t040.gcode` | 2,80 mm | 27 | 0,58 g | ~11 min 7 s |
| `cuerpo_usb_t050.gcode` | 2,80 mm | 27 | 0,60 g | ~11 min 13 s |
| `cuerpo_usb_t060.gcode` | 2,80 mm | 27 | 0,62 g | ~11 min 17 s |

Ajustes del corte (están documentados también al final de cada `.gcode`):

- **Alturas**: primera capa **0,20 mm**, resto **0,10 mm** → t = 0,30/0,40/0,50/0,60
  son exactamente 2/3/4/5 capas y la empuñadura (2,80 mm) 27 capas.
- **Temperaturas**: 210 °C en la primera capa y 205 °C después; cama 60 °C. El
  ventilador arranca al 100 % en la 2.ª capa (apagado en la 1.ª).
- **100 % relleno** rectilíneo, 3 perímetros, **brim 4 mm**, 1 vuelta de skirt,
  **sin soportes**, compensación de pie de elefante 0,1 mm, retracción 5 mm.
- **Velocidades** del perfil HIGHDETAIL (pared exterior 25, pared 40, relleno
  50, sólido 40, primera capa 20 mm/s); viaje 150 mm/s.
- **Inicio**: G28 y purga estándar de Creality en el borde izquierdo (X = 2,
  Y de 10 a 140), con 30 s de calentamiento previo. **No hace G29/M420**:
  nivelar la cama a mano antes. **Fin**: sube Z, presenta la pieza en X = 5 y
  apaga cama, boquilla, ventilador y motores.
- **Cama**: X/Y 80–151 mm y 87–143 mm en el kit (centrado en 115,5; cabe de
  sobra en 220 × 220 mm), Z máx. 2,80 mm.

Notas prácticas:

- La rampa delantera de 0,80 mm se imprime como escalera de 0,10 mm (la punta
  se acorta en cada capa): no hay voladizos y no hacen falta soportes.
- Quitar el **brim** con cúter/desbarbador. La cara de pegado a la PCB es la
  cara Z = 0 (la que estaba en la cama): dejará el borde del brim, pero la
  superficie plana debe quedar limpia y sin rebabas gruesas.
- En el kit, las dos lengüetas acaban a 0,4 y 0,5 mm; las empuñaduras suben a
  2,8 mm. Es normal que el cabezal siga 27 capas aunque las lengüetas ya estén.
- Copiar el `.gcode` a la microSD (a la raíz o en una carpeta) e imprimir desde
  la pantalla. Si la primera capa no se pega: ajustar el tornillo de nivelación
  / Z offset, no el G-code.
- Si tu PLA pide otra temperatura: editar `first_layer_temperature` y
  `temperature` (y las de cama si hace falta) en `ender3_pla.ini` y ejecutar
  `python slice_ender3.py`; o buscar y sustituir en el `.gcode` las líneas
  `M104`/`M109`/`M140`/`M190` (boquilla `S210` en la 1.ª capa y `S205` después;
  cama `S60`). No tocar `M140 S0`/`M104 S0` del final.
- Si se cambia el espesor de la PCB y se reexporta un STL con otro `t`, cortarlo
  de nuevo con `slice_ender3.py` (o copiar el STL sobre uno de los nombres de
  `JOBS`); el primer layer de 0,20 + 0,10 encaja con cualquier `t` múltiplo de
  0,10 mm.

Regenerar todo (requiere `prusa-slicer-console.exe`; por defecto lo busca en la
copia portable de Temp, o pasar `--slicer RUTA` o definir `PRUSASLICER_EXE`):

```powershell
cd 3d\lengueta_usb
python slice_ender3.py
```

## Montaje

1. Limpiar la cara inferior de la PCB con un poco de alcohol isopropílico y
   secar.
2. **Probar en seco antes de pegar**: presentar el respaldo sobre la cara
   inferior de la PCB (sin pegar) y encajar el conjunto en el puerto USB sin
   forzar. Debe entrar con una presión suave, como un pendrive.
3. Fijar el respaldo con **cinta de doble cara ultrafina** (~0,05 mm, tipo
   *tissue* de 0,05–0,10 mm) repartida en la cara Z = 0, o con **2–3 gotas
   diminutas de cianocrilato** en el centro (no en el borde; la humedad del
   ciano puede dejar un halo blanco). Mantener presionado 10–30 s.
4. **No usar pegamento termofusible** (añade espesor irregular) ni silicona
   caliente. No pegamento en exceso que escurra hacia los bordes.
5. No cubrir ni rozar los dedos dorados. Con el respaldo montado, los dedos
   de la **cara superior** siguen accesibles y no se tocan. El PAD táctil
   (PA0) está en la cara superior y no se ve afectado.
6. En la variante **cuerpo**, verificar que la ranura trasera (hueco
   rectangular junto al borde trasero, lado GND) sigue libre.

Consejo: si usas cinta, pega primero la cinta al respaldo (a la cara Z = 0),
recorta lo que asome, y luego presiona la PCB encima. Al ser la empuñadura de
2,80 mm, la cinta de doble cara normal (0,15 mm) se nota en el total: usar
la ultrafina.

## Comprobaciones y avisos

- El respaldo queda **0,15 mm dentro** por cada lado y su punta **0,18 mm
  antes** del borde USB de la PCB; el cuerpo llega hasta 0,15 mm del borde
  trasero. Es decir, nunca sobresale de la PCB.
- No se ha probado todavía en un puerto USB real. Si el cuerpo no
  entra por el marco del puerto, usar la lengüeta; si aun así holgase, subir
  `t` a 0,50/0,60.
- Un espesor excesivo puede forzar el conector; si hay que empujar con fuerza,
  es demasiado grueso.
- PLA se ablanda con el calor (> ~55 °C): no dejar la llave en un coche al
  sol con la variante de PLA si el puerto va justo.
- Este respaldo **no sustituye** la lámina de inserción macho de un pendrive;
  en puertos con holgura lateral la PCB puede moverse un poco. Es una pieza
  de refuerzo/ergonomía, no un conector.
- Verificar tras pegar que el conjunto pesa y se comporta como un USB normal
  y que la PCB sigue enumerando (`1A86:FE07`).
