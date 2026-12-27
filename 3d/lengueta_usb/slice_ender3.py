# -*- coding: utf-8 -*-
"""
slice_ender3.py - G-code listo para imprimir en Creality Ender 3 (PLA, boquilla 0,4 mm)
                  los respaldos de lengueta_usb.scad, usando PrusaSlicer en consola.

Genera en la carpeta gcode/:
    lengueta_usb_t030/t040/t050/t060.gcode   (variante lengueta, solo insercion)
    cuerpo_usb_t040/t050/t060.gcode           (variante cuerpo con empunadura)
    kit_prueba_ajuste.gcode                   (lengueta + cuerpo, t=0,40 y t=0,50)

El kit parte de kit_prueba_ajuste.stl, que este mismo script compone a partir de los
STL individuales (la consola de PrusaSlicer corta cada STL por separado y el ultimo
pisa la salida). Despues de cortar, comprueba cada G-code: temperaturas, capas, altura,
que no haya soportes, que todo quede dentro de la cama y la geometria clave.

Config de corte: ender3_pla.ini (perfil "Creality Ender-3 (0.4 mm nozzle)" +
"0.10 mm HIGHDETAIL" + "Generic PLA @CREALITY" de PrusaSlicer 2.9.8, con
relleno 100 % rectilinear, brim 4 mm, sin soportes; capa 0,10 mm / primera capa
0,20 mm; 210 C primera capa y 205 C despues; cama 60 C).

Uso:
    python slice_ender3.py
    python slice_ender3.py --slicer "C:\\ruta\\prusa-slicer-console.exe"

Requiere PrusaSlicer (prusa-slicer-console.exe). Por defecto lo busca en
PRUSASLICER_EXE y en el PATH (o pasar --slicer RUTA).
"""
import argparse
import os
import re
import shutil
import subprocess
import sys

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

HERE = os.path.dirname(os.path.abspath(__file__))
CONFIG = os.path.join(HERE, "ender3_pla.ini")
OUTDIR = os.path.join(HERE, "gcode")

# Cama segun el perfil de PrusaSlicer para Ender 3: 3..228 mm en X e Y; centro 115,5
CENTER = (115.5, 115.5)
CENTER_ARG = "115.5,115.5"
BED_MIN, BED_MAX = 3.0, 228.0

# Capas: primera 0,20 mm y resto 0,10 mm -> cualquier t multiplo de 0,10 encaja exacto
FIRST_LAYER, LAYER = 0.20, 0.10
TB = 2.80               # altura de la empunadura del cuerpo
RAMP_LEN = 0.80         # rampa delantera (de t a 0,18 mm)
GRIP_LEN = 12.20 - 4.087   # largo de la empunadura completa (x_grip - x_back) = 8,113 mm

# (STL, G-code, altura total mm, tipo)
JOBS = [
    ("lengueta_usb_t030.stl", "lengueta_usb_t030.gcode", 0.30, "lengueta"),
    ("lengueta_usb_t040.stl", "lengueta_usb_t040.gcode", 0.40, "lengueta"),
    ("lengueta_usb_t050.stl", "lengueta_usb_t050.gcode", 0.50, "lengueta"),
    ("lengueta_usb_t060.stl", "lengueta_usb_t060.gcode", 0.60, "lengueta"),
    ("cuerpo_usb_t040.stl", "cuerpo_usb_t040.gcode", TB, "cuerpo"),
    ("cuerpo_usb_t050.stl", "cuerpo_usb_t050.gcode", TB, "cuerpo"),
    ("cuerpo_usb_t060.stl", "cuerpo_usb_t060.gcode", TB, "cuerpo"),
]

# Placa del kit: (STL, centro X, centro Y) relativos al centro de la placa
KIT_STL = "kit_prueba_ajuste.stl"
KIT_GCODE = "kit_prueba_ajuste.gcode"
KIT_LAYOUT = [
    ("lengueta_usb_t040.stl", -20.0, 15.0),
    ("cuerpo_usb_t040.stl", 20.0, 15.0),
    ("lengueta_usb_t050.stl", -20.0, -15.0),
    ("cuerpo_usb_t050.stl", 20.0, -15.0),
]
KIT_THIN_END_Z = 0.50   # por encima de esta altura solo quedan las empunaduras


# --------------------------------------------------------------------------- STL
def read_stl_facets(path):
    """Lee un STL ASCII y devuelve [(normal, [v0, v1, v2]), ...]."""
    with open(path, "r", encoding="utf-8", errors="ignore") as fh:
        lines = fh.read().splitlines()
    if not lines or not lines[0].strip().startswith("solid"):
        raise SystemExit(f"{os.path.basename(path)} no es un STL ASCII")
    facets = []
    i = 0
    while i < len(lines):
        s = lines[i].strip()
        if s.startswith("facet normal"):
            n = [float(x) for x in s.split()[2:5]]
            v = []
            j = i + 1
            while j < len(lines) and not lines[j].strip().startswith("endfacet"):
                t = lines[j].strip()
                if t.startswith("vertex"):
                    v.append([float(x) for x in t.split()[1:4]])
                j += 1
            if len(v) != 3:
                raise SystemExit(f"{os.path.basename(path)}: facet sin 3 vertices")
            facets.append((n, v))
            i = j
        i += 1
    return facets


def stl_bbox(path):
    xs, ys, zs = [], [], []
    for _, v in read_stl_facets(path):
        for p in v:
            xs.append(p[0]); ys.append(p[1]); zs.append(p[2])
    return (min(xs), max(xs), min(ys), max(ys), min(zs), max(zs))


def build_kit_stl():
    """Compone kit_prueba_ajuste.stl con las 4 piezas separadas (en mm, Z=0 en la cama)."""
    out = os.path.join(HERE, KIT_STL)
    n_tri = 0
    with open(out, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("solid kit_prueba_ajuste\n")
        for fn, tx, ty in KIT_LAYOUT:
            path = os.path.join(HERE, fn)
            facets = read_stl_facets(path)
            xs = [p[0] for _, v in facets for p in v]
            ys = [p[1] for _, v in facets for p in v]
            cx, cy = (min(xs) + max(xs)) / 2.0, (min(ys) + max(ys)) / 2.0
            for n, v in facets:
                fh.write("  facet normal %s %s %s\n    outer loop\n"
                         % tuple("%g" % x for x in n))
                for p in v:
                    fh.write("      vertex %.6f %.6f %.6f\n"
                             % (p[0] - cx + tx, p[1] - cy + ty, p[2]))
                fh.write("    endloop\n  endfacet\n")
                n_tri += 1
        fh.write("endsolid kit_prueba_ajuste\n")
    return out, n_tri


# ------------------------------------------------------------------------ slicer
def find_slicer(arg):
    cands = [arg, os.environ.get("PRUSASLICER_EXE"),
             shutil.which("prusa-slicer-console"), shutil.which("prusa-slicer"),
             shutil.which("prusaslicer")]
    for c in cands:
        if c and os.path.isfile(c):
            return os.path.abspath(c)
    sys.exit("No encuentro prusa-slicer-console.exe. Pasa --slicer RUTA o define PRUSASLICER_EXE.\n"
             "Descarga: https://github.com/prusa3d/PrusaSlicer/releases (PrusaSlicer-2.9.8.zip).")


def slice_file(slicer, stl, gcode):
    cmd = [slicer, "--load", CONFIG, "--center", CENTER_ARG,
           "--export-gcode", "-o", gcode, stl]
    r = subprocess.run(cmd, capture_output=True, text=True, errors="replace")
    if r.returncode != 0 or not os.path.exists(gcode):
        print(r.stdout[-2000:])
        print(r.stderr[-2000:])
        raise SystemExit(f"PrusaSlicer fallo con {os.path.basename(stl)}")


# ------------------------------------------------------------------- verificacion
def parse_gcode(path):
    """Devuelve config, capas (z, h, tipos, movimientos extruidos X/Y) y tipos usados."""
    with open(path, "r", encoding="utf-8", errors="ignore") as fh:
        text = fh.read()
    cfg, layers, types = {}, [], set()
    cur, cur_type, in_cfg = None, None, False
    for line in text.splitlines():
        s = line.strip()
        if s == "; prusaslicer_config = begin":
            in_cfg = True
            continue
        if s == "; prusaslicer_config = end":
            in_cfg = False
            continue
        if in_cfg:
            if s.startswith("; ") and " = " in s:
                k, v = s[2:].split(" = ", 1)
                cfg.setdefault(k, v.strip())
            continue
        if s.startswith(";LAYER_CHANGE"):
            cur = {"z": None, "h": None, "types": set(), "moves": []}
            layers.append(cur)
            continue
        if s.startswith(";Z:") and cur is not None and cur["z"] is None:
            cur["z"] = float(s[3:])
            continue
        if s.startswith(";HEIGHT:") and cur is not None:
            cur["h"] = float(s[8:])
            continue
        if s.startswith(";TYPE:"):
            cur_type = s[6:].strip()
            types.add(cur_type)
            if cur is not None:
                cur["types"].add(cur_type)
            continue
        if s.startswith("G1 ") or s.startswith("G0 "):
            if cur is None or cur_type == "Custom":
                continue
            m = dict(re.findall(r"([XYZE])(-?\d*\.?\d+)", s))
            if "X" in m and "Y" in m and "E" in m:
                cur["moves"].append((float(m["X"]), float(m["Y"]), float(m["E"]), cur_type))
    return {"cfg": cfg, "layers": layers, "types": types, "text": text}


class Checker:
    def __init__(self, name):
        self.name = name
        self.errors = []
        self.oks = 0

    def check(self, cond, msg):
        if cond:
            self.oks += 1
        else:
            self.errors.append(msg)

    def near(self, val, target, tol, msg):
        self.check(abs(val - target) <= tol, f"{msg}: {val:.3f} (esperado {target:.3f} +- {tol})")


def check_common(ck, res, height):
    cfg, layers, text, types = res["cfg"], res["layers"], res["text"], res["types"]
    # --- configuracion de corte ---
    exp_cfg = {
        "temperature": "205", "first_layer_temperature": "210",
        "bed_temperature": "60", "first_layer_bed_temperature": "60",
        "fill_density": "100%", "fill_pattern": "rectilinear",
        "layer_height": "0.1", "first_layer_height": "0.2",
        "brim_width": "4", "support_material": "0", "spiral_vase": "0",
        "gcode_flavor": "marlin", "nozzle_diameter": "0.4",
        "filament_diameter": "1.75", "elefant_foot_compensation": "0.1",
        "disable_fan_first_layers": "1",
    }
    for k, v in exp_cfg.items():
        ck.check(cfg.get(k) == v, f"config {k}={cfg.get(k)!r}, esperado {v!r}")
    ck.check("228" in cfg.get("bed_shape", ""), f"bed_shape inesperado: {cfg.get('bed_shape')}")

    # --- comandos de temperatura / inicio / fin ---
    for s in ("M104 S150", "M140 S60", "G28", "M190 S60", "M109 S210", "M106 S255",
              "M104 S205", "M140 S0", "M107", "M104 S0", "M84"):
        ck.check(s in text, f"falta {s!r} en el G-code")
    ck.check("G29" not in text and "M420" not in text, "no debe nivelar (G29/M420)")

    # --- sin soportes ---
    sup = [t for t in types if "Support" in t]
    ck.check(not sup, f"hay soportes: {sup}")
    ck.check("Skirt/Brim" in layers[0]["types"], "la primera capa no tiene Skirt/Brim")

    # --- capas y alturas ---
    exp_layers = int(round((height - FIRST_LAYER) / LAYER)) + 1
    ck.check(len(layers) == exp_layers, f"capas {len(layers)}, esperado {exp_layers}")
    for i, l in enumerate(layers):
        exp_z = round(FIRST_LAYER + i * LAYER, 4)
        ck.check(l["z"] is not None and abs(l["z"] - exp_z) < 1e-6,
                 f"capa {i}: z={l['z']}, esperado {exp_z}")
        ck.check(len(l["moves"]) > 0, f"capa {i} vacia")
    if layers:
        ck.near(layers[0]["h"] or 0.0, 0.2, 1e-6, "altura primera capa")
    ck.near(layers[-1]["z"] or 0.0, height, 1e-6, "altura final")
    # --- todo dentro de la cama (solo extrusiones; el inicio imprime en X=2) ---
    out = [(x, y) for l in layers for x, y, _, _ in l["moves"]
           if not (BED_MIN <= x <= BED_MAX and BED_MIN <= y <= BED_MAX)]
    ck.check(not out, f"{len(out)} extrusiones fuera de la cama (p.ej. {out[:2]})")
    return layers


def piece_moves(layer, box, margin=0.05):
    """Movimientos de extruido de la pieza (sin brim/skirt) dentro de su huella."""
    x0, x1, y0, y1 = box
    return [(x, y) for x, y, _, t in layer["moves"]
            if t != "Skirt/Brim"
            and x0 - margin <= x <= x1 + margin and y0 - margin <= y <= y1 + margin]


def wall_inset():
    """Retroceso del centro de la pared exterior respecto al borde del STL, mm.
    external_perimeter_extrusion_width = 0.42 -> 0.21 mm."""
    return 0.21


def expected_xmax(height, kind, t_val, z_layer, bx0, bx1):
    """Xmax teorico (centro de la pared exterior) de una capa del modelo.
    PrusaSlicer corta en el plano medio de la capa (zs = z - 0.05)."""
    zs = z_layer - 0.05
    ins = wall_inset()
    t = height if kind == "lengueta" else t_val
    if zs <= 0.18:
        return bx1 - ins                      # toda la rampa entra en la capa
    if zs < t:
        ramp = (zs - 0.18) / (t - 0.18) * RAMP_LEN
        return bx1 - ins - ramp               # rampa delantera (de t a 0,18 mm)
    # Cuerpo por encima de t: empunadura + transicion (de tb a t entre x_grip y x_thin)
    frac = min(1.0, (TB - zs) / (TB - t))
    return bx0 + GRIP_LEN + frac * 1.3 - ins


def verify_single(res, height, kind, box, t_val=None):
    ck = Checker(kind)
    layers = check_common(ck, res, height)
    bx0, bx1, by0, by1 = box
    ins = wall_inset()
    xmaxs = []
    for i, l in enumerate(layers):
        pm = piece_moves(l, box)
        ck.check(len(pm) > 0, f"capa {i} (z={l['z']}): sin material en la pieza")
        if not pm:
            xmaxs.append(float("nan"))
            continue
        xs = [p[0] for p in pm]; ys = [p[1] for p in pm]
        # primera capa: compensacion de pie de elefante (0,1 mm); resto: pared a 0,21
        tol0 = 0.16 if i == 0 else 0.08
        ck.near(min(xs), bx0 + ins, tol0, f"capa {i}: Xmin")
        ck.near(min(ys), by0 + ins, tol0, f"capa {i}: Ymin")
        ck.near(max(ys), by1 - ins, tol0, f"capa {i}: Ymax")
        exp_x = expected_xmax(height, kind, t_val, l["z"], bx0, bx1)
        ck.near(max(xs), exp_x, tol0 + 0.02, f"capa {i} (z={l['z']}): Xmax")
        xmaxs.append(max(xs))

    # resumen de la geometria clave
    if kind == "lengueta":
        # la punta se acorta en cada capa (rampa en escalera, sin voladizos);
        # la capa 0 encoge 0,1 mm mas por la compensacion de pie de elefante
        for i in range(1, len(xmaxs)):
            step = 0.02 if i == 1 else 0.10
            ck.check(xmaxs[i] <= xmaxs[i - 1] - step,
                     f"rampa: capa {i} Xmax {xmaxs[i]:.2f} no baja respecto a {xmaxs[i-1]:.2f}")
    else:
        # las capas con z > t solo deben existir en la empunadura/transicion
        for i, l in enumerate(layers):
            if l["z"] > t_val + 1e-9:
                ck.check(xmaxs[i] < bx0 + 9.6,
                         f"capa {i} z={l['z']}: Xmax {xmaxs[i]:.2f} se sale de la empunadura")
        top_off = xmaxs[-1] - bx0
        ck.check(7.7 <= top_off <= 8.1,
                 f"capa superior (z={TB}) acaba a {top_off:.2f} mm del borde trasero (empunadura {GRIP_LEN:.3f})")
    return ck, xmaxs


def verify_kit(res):
    ck = Checker("kit")
    layers = check_common(ck, res, TB)   # 27 capas: manda el cuerpo (2,8 mm)
    # capa 0: las 4 piezas + brim + skirt ocupan la placa centrada
    l0 = layers[0]
    xs = [p[0] for p in l0["moves"]]; ys = [p[1] for p in l0["moves"]]
    ck.check(79.5 <= min(xs) <= 81.0, f"capa 0: Xmin {min(xs):.2f}")
    ck.check(150.0 <= max(xs) <= 151.5, f"capa 0: Xmax {max(xs):.2f}")
    ck.check(87.0 <= min(ys) <= 88.5, f"capa 0: Ymin {min(ys):.2f}")
    ck.check(142.5 <= max(ys) <= 144.0, f"capa 0: Ymax {max(ys):.2f}")
    # capa z=0.4: las placas finas y las empunaduras siguen enteras (X hasta ~143)
    lz4 = [l for l in layers if abs(l["z"] - 0.40) < 1e-6][0]
    x4 = [p[0] for p in lz4["moves"]]
    ck.check(142.8 <= max(x4) <= 144.0, f"z=0.40: Xmax {max(x4):.2f} (las lenguetas deben llegar al extremo)")
    ck.check(86.8 <= min(x4) <= 88.0, f"z=0.40: Xmin {min(x4):.2f}")
    # a partir de z=0.60 solo quedan las dos empunaduras (X 122..132, dos filas en Y)
    for l in layers:
        if l["z"] <= KIT_THIN_END_Z + 1e-9:
            continue
        bad = [(x, y) for x, y, _, _ in l["moves"]
               if not (121.9 <= x <= 132.4 and ((94.4 <= y <= 106.6) or (124.4 <= y <= 136.6)))]
        ck.check(not bad, f"z={l['z']}: {len(bad)} movimientos fuera de las empunaduras (p.ej. {bad[:2]})")
        ck.check(len(l["moves"]) > 50, f"z={l['z']}: muy pocos movimientos")
    return ck


def summary(path):
    res = parse_gcode(path)
    txt = res["text"]
    g = re.search(r"; total filament used \[g\] = ([\d.]+)", txt)
    t = re.search(r"; estimated printing time \(normal mode\) = (.+)", txt)
    return (res["cfg"].get("filament_type", "PLA"), float(g.group(1)) if g else -1.0,
            t.group(1).strip() if t else "?", len(res["layers"]))


# ---------------------------------------------------------------------------- main
def main():
    ap = argparse.ArgumentParser(description="Genera G-code Ender 3 (PLA) para la lengueta USB")
    ap.add_argument("--slicer", help="ruta a prusa-slicer-console.exe")
    args = ap.parse_args()

    slicer = find_slicer(args.slicer)
    if not os.path.isfile(CONFIG):
        sys.exit(f"Falta {CONFIG}")
    os.makedirs(OUTDIR, exist_ok=True)
    print("PrusaSlicer:", slicer)
    print("Config     :", CONFIG)

    ok = True
    rows = []

    # --- STL individuales ---
    for stl_name, gname, height, kind in JOBS:
        stl = os.path.join(HERE, stl_name)
        if not os.path.isfile(stl):
            sys.exit(f"Falta {stl}")
        gpath = os.path.join(OUTDIR, gname)
        slice_file(slicer, stl, gpath)
        res = parse_gcode(gpath)
        res["file"] = gname
        bx = stl_bbox(stl)
        half_x, half_y = (bx[1] - bx[0]) / 2.0, (bx[3] - bx[2]) / 2.0
        box = (CENTER[0] - half_x, CENTER[0] + half_x, CENTER[1] - half_y, CENTER[1] + half_y)
        t_val = int(re.search(r"_t(\d{3})", gname).group(1)) / 100.0
        ck, _ = verify_single(res, height, kind, box, t_val)

        fil, grams, time_s, nlay = summary(gpath)
        rows.append((gname, height, nlay, fil, grams, time_s, os.path.getsize(gpath)))
        if not ck.errors:
            print(f"  OK    {gname:28s} {height:.2f} mm  {nlay:2d} capas  {grams:5.2f} g  {time_s}")
        else:
            ok = False
            print(f"  FALLO {gname}")
            for e in ck.errors[:12]:
                print("          -", e)

    # --- kit (placa con 4 piezas) ---
    kit_path, n_tri = build_kit_stl()
    gpath = os.path.join(OUTDIR, KIT_GCODE)
    slice_file(slicer, kit_path, gpath)
    res = parse_gcode(gpath)
    ck = verify_kit(res)
    fil, grams, time_s, nlay = summary(gpath)
    rows.append((KIT_GCODE, TB, nlay, fil, grams, time_s, os.path.getsize(gpath)))
    if not ck.errors:
        print(f"  OK    {KIT_GCODE:28s} {TB:.2f} mm  {nlay:2d} capas  {grams:5.2f} g  {time_s}")
    else:
        ok = False
        print(f"  FALLO {KIT_GCODE}")
        for e in ck.errors[:12]:
            print("          -", e)

    print("\nResumen (PLA):")
    print(f"  {'G-code':28s} {'altura':>7s} {'capas':>5s} {'PLA g':>6s}  tiempo")
    for gname, height, nlay, fil, grams, time_s, size in rows:
        print(f"  {gname:28s} {height:6.2f}  {nlay:5d} {grams:6.2f}  {time_s}")

    if not ok:
        sys.exit("\nHAY FALLOS en la verificacion de los G-code")
    print("\nRESULTADO: TODO OK")


if __name__ == "__main__":
    main()
