# -*- coding: utf-8 -*-
"""
preview_lengueta.py - vistas previas y comprobaciones de la lengueta USB impresa.

Genera (en esta misma carpeta):
    plano_lengueta.png     plano acotado + secciones longitudinales
    vista_piezas_3d.png    lengüeta simple vs. cuerpo con empuñadura
    montaje_3d.png         PCB + respaldo, visto desde arriba y desde abajo

Solo usa numpy + Pillow.  Uso:  python preview_lengueta.py
"""
import os
import sys
import math
from functools import lru_cache

import numpy as np
from PIL import Image, ImageDraw, ImageFont, ImageChops

HERE = os.path.dirname(os.path.abspath(__file__))
try:
    sys.stdout.reconfigure(encoding='utf-8', errors='replace')
except Exception:
    pass

# --------------------------------------------------------------------------
#  Datos reales de la PCB (contorno del Gerber, mm)
# --------------------------------------------------------------------------
X_MIN, X_MAX = 3.937, 25.781          # largo 21,844
Y_MIN, Y_MAX = -12.65251, -0.71451    # ancho 11,938
XC, YC = (X_MIN + X_MAX) / 2.0, (Y_MIN + Y_MAX) / 2.0
INSET = 0.15
HW = (Y_MAX - Y_MIN) / 2.0 - INSET     # 5,819 -> ancho 11,638

BOARD_T = 1.60                         # supuesto (no consta en Gerbers)
TAPE = 0.05

#  Parámetros del modelo (deben coincidir con lengueta_usb.scad)
T_DEF, TB_DEF = 0.40, 2.80
RAMP_LEN, T_TIP = 0.80, 0.18
X_TIP = 25.60                          # punta del respaldo (0,181 antes de la PCB)
X_THIN = 13.50                         # extremo trasero de la lengüeta simple
X_GRIP = 12.20                         # fin de la empuñadura completa
X_BACK = 4.087                         # extremo trasero del cuerpo
R_BACK, R_TIP = 0.80, 0.90

#  Ranura pasante de la PCB (contorno GKO)
SLOT_X0, SLOT_X1 = 4.699, 8.001
SLOT_Y0, SLOT_Y1 = -11.811, -10.795
SLOT_R = 0.254

#  Almohadillas USB (GTS): centros y anchos
PADS = [
    ("GND", -10.21437, 1.50, 24.779),
    ("D+",   -7.7145,  1.00, 23.779),
    ("D\u2212", -5.7145, 1.00, 23.779),
    ("5V",   -3.21463, 1.50, 24.779),
]
PAD_X0 = 17.279

#  PAD táctil expuesto (apertura de máscara D10) aprox.
TP_X0, TP_X1 = 4.394, 8.306
TP_Y0, TP_Y1 = -10.211, -1.219

# --------------------------------------------------------------------------
#  Paleta y utilidades
# --------------------------------------------------------------------------
CANVAS = (243, 246, 249)
PANEL = (255, 255, 255)
PANEL_LINE = (213, 221, 229)
CARD = (246, 248, 251)
INK = (26, 32, 40)
MUTED = (92, 104, 116)
GREEN = (27, 105, 72)
GREEN_D = (16, 76, 52)
GREEN_F = (216, 234, 222)
ORANGE = (214, 96, 12)
ORANGE_D = (162, 66, 6)
ORANGE_F = (244, 150, 46)
GOLD = (232, 177, 66)
GOLD_D = (150, 105, 25)
GOLD_PAD = (203, 157, 76)
U1C = (48, 48, 54)
BG_TOP, BG_BOT = (25, 33, 42), (10, 15, 21)


def es(v, nd=2):
    """Número con coma decimal (estilo español)."""
    return f"{v:.{nd}f}".replace(".", ",")


@lru_cache(maxsize=None)
def font(size, bold=False):
    fname = "arialbd.ttf" if bold else "arial.ttf"
    try:
        return ImageFont.truetype(os.path.join(r"C:\Windows\Fonts", fname), size)
    except OSError:
        return ImageFont.load_default()


def fit_font(draw, text, size, bold, max_w, min_size=10):
    while size > min_size and draw.textlength(text, font=font(size, bold)) > max_w:
        size -= 1
    return font(size, bold)


def rrect_pts(x0, y0, x1, y1, r, n=14):
    """Puntos de un rectángulo redondeado con radio único o tupla (tl,tr,br,bl)."""
    if isinstance(r, (int, float)):
        r = (r, r, r, r)
    rtl, rtr, rbr, rbl = r
    pts = []
    corners = [
        (x0 + rtl, y0 + rtl, rtl, 180, 270),
        (x1 - rtr, y0 + rtr, rtr, 270, 360),
        (x1 - rbr, y1 - rbr, rbr, 0, 90),
        (x0 + rbl, y1 - rbl, rbl, 90, 180),
    ]
    for cx, cy, rad, a0, a1 in corners:
        if rad <= 0:
            pts.append((cx, cy))
            continue
        for k in range(n + 1):
            a = math.radians(a0 + (a1 - a0) * k / n)
            pts.append((cx + rad * math.cos(a), cy + rad * math.sin(a)))
    return pts


def fill_poly(draw, pts, col):
    draw.polygon([(float(x), float(y)) for x, y in pts], fill=col)


def stroke_poly(draw, pts, col, width=2):
    p = [(float(x), float(y)) for x, y in pts]
    draw.line(p + [p[0]], fill=col, width=width, joint="curve")


def text_pill(img, xy, text, fnt_, fill=INK, bg=(255, 252, 246), pad=(9, 5), radius=7,
              anchor="mm", align="center", spacing=3, outline=None):
    dr = ImageDraw.Draw(img)
    bb = dr.multiline_textbbox(xy, text, font=fnt_, anchor=anchor, align=align, spacing=spacing)
    dr.rounded_rectangle([bb[0] - pad[0], bb[1] - pad[1], bb[2] + pad[0], bb[3] + pad[1]],
                         radius=radius, fill=bg, outline=outline, width=1 if outline else 0)
    dr.multiline_text(xy, text, font=fnt_, fill=fill, anchor=anchor, align=align, spacing=spacing)


def text_rot(img, center, text, fnt_, fill=INK, angle=90, bg=None, pad=4, spacing=3):
    """Texto (multilínea) rotado y centrado en 'center'."""
    tmp_dr = ImageDraw.Draw(Image.new("RGBA", (10, 10)))
    bb = tmp_dr.multiline_textbbox((0, 0), text, font=fnt_, align="center", spacing=spacing)
    tw, th = int(bb[2] - bb[0]) + 4, int(bb[3] - bb[1]) + 4
    tmp = Image.new("RGBA", (tw, th), (0, 0, 0, 0))
    td = ImageDraw.Draw(tmp)
    td.multiline_text((2 - bb[0], 2 - bb[1]), text, font=fnt_, fill=fill, align="center", spacing=spacing)
    rot = tmp.rotate(angle, expand=True, resample=Image.Resampling.BICUBIC)
    px, py = int(round(center[0] - rot.width / 2)), int(round(center[1] - rot.height / 2))
    if bg is not None:
        dr = ImageDraw.Draw(img)
        dr.rounded_rectangle([px - pad, py - pad, px + rot.width + pad, py + rot.height + pad],
                             radius=5, fill=bg)
    img.paste(rot, (px, py), rot)


def dim_h(draw, x0, x1, y, col=INK, lw=2, arrow=10):
    draw.line([(x0, y), (x1, y)], fill=col, width=lw)
    draw.polygon([(x0, y), (x0 + arrow, y - 4), (x0 + arrow, y + 4)], fill=col)
    draw.polygon([(x1, y), (x1 - arrow, y - 4), (x1 - arrow, y + 4)], fill=col)


def dim_v(draw, x, y0, y1, col=INK, lw=2, arrow=10):
    draw.line([(x, y0), (x, y1)], fill=col, width=lw)
    draw.polygon([(x, y0), (x - 4, y0 + arrow), (x + 4, y0 + arrow)], fill=col)
    draw.polygon([(x, y1), (x - 4, y1 - arrow), (x + 4, y1 - arrow)], fill=col)


# --------------------------------------------------------------------------
#  STL: lectura y comprobaciones
# --------------------------------------------------------------------------
def load_stl(path):
    v = []
    with open(path, "r", encoding="utf-8", errors="ignore") as fh:
        for line in fh:
            s = line.lstrip()
            if s.startswith("vertex "):
                _, x, y, z = s.split()
                v.append((float(x), float(y), float(z)))
    return np.asarray(v, dtype=np.float64).reshape(-1, 3, 3)


def stl_info(path):
    T = load_stl(path)
    P = T.reshape(-1, 3)
    mn, mx = P.min(axis=0), P.max(axis=0)
    cr = np.cross(T[:, 1] - T[:, 0], T[:, 2] - T[:, 0])
    ar = np.linalg.norm(cr, axis=1) / 2.0
    vol = float(np.einsum("ij,ij->i", T[:, 0], np.cross(T[:, 1], T[:, 2])).sum() / 6.0)
    # aristas: cada una debe aparecer exactamente 2 veces (malla cerrada)
    def key(p):
        return tuple(np.round(p, 5))
    edges = {}
    for tri in T:
        for a, b in ((0, 1), (1, 2), (2, 0)):
            e = tuple(sorted((key(tri[a]), key(tri[b]))))
            edges[e] = edges.get(e, 0) + 1
    bad_edges = sum(1 for c in edges.values() if c != 2)
    return {
        "file": os.path.basename(path), "n": len(T), "mn": mn, "mx": mx,
        "size": mx - mn, "vol": vol, "area": float(ar.sum()),
        "deg": int((ar < 1e-10).sum()), "bad_edges": bad_edges,
        "closed": bad_edges == 0 and (ar < 1e-10).sum() == 0,
    }


def top_at(T, Xb, Yb):
    """Cota superior de la pieza en (Xb,Yb) de la PCB (None si no hay material)."""
    x, y = Xb - XC, Yb - YC
    hits = []
    for tri in T:
        a, b, c = tri
        v0, v1, v2 = b[:2] - a[:2], c[:2] - a[:2], np.array([x, y]) - a[:2]
        den = v0[0] * v1[1] - v0[1] * v1[0]
        if abs(den) < 1e-12:
            continue
        u = (v2[0] * v1[1] - v2[1] * v1[0]) / den
        v = (v0[0] * v2[1] - v0[1] * v2[0]) / den
        if u >= -1e-9 and v >= -1e-9 and u + v <= 1 + 1e-9:
            hits.append(a[2] + u * (b[2] - a[2]) + v * (c[2] - a[2]))
    return max(hits) if hits else None


# --------------------------------------------------------------------------
#  Render 3D con z-buffer (ortográfico, numpy puro)
# --------------------------------------------------------------------------
def quad(tris, cols, pts, col):
    a, b, c, d = (np.asarray(p, dtype=np.float64) for p in pts)
    tris.extend(([a, b, c], [a, c, d]))
    cols.extend((col, col))


def box(tris, cols, x0, x1, y0, y1, z0, z1, side, top=None, bottom=None):
    top = side if top is None else top
    bottom = side if bottom is None else bottom
    # +z, -z
    quad(tris, cols, [(x0, y0, z1), (x1, y0, z1), (x1, y1, z1), (x0, y1, z1)], top)
    quad(tris, cols, [(x0, y0, z0), (x0, y1, z0), (x1, y1, z0), (x1, y0, z0)], bottom)
    # laterales
    quad(tris, cols, [(x0, y0, z0), (x1, y0, z0), (x1, y0, z1), (x0, y0, z1)], side)
    quad(tris, cols, [(x1, y0, z0), (x1, y1, z0), (x1, y1, z1), (x1, y0, z1)], side)
    quad(tris, cols, [(x1, y1, z0), (x0, y1, z0), (x0, y1, z1), (x1, y1, z1)], side)
    quad(tris, cols, [(x0, y1, z0), (x0, y0, z0), (x0, y0, z1), (x0, y1, z1)], side)


def render(tris, cols, W, H, az, el, ss=2, margin=44, bg_top=BG_TOP, bg_bot=BG_BOT):
    """Cámara orbitando alrededor del centro de la escena (az/el en grados)."""
    tris = np.asarray(tris, dtype=np.float64)
    cols = np.asarray(cols, dtype=np.float64)
    Ws, Hs = W * ss, H * ss

    az_r, el_r = math.radians(az), math.radians(el)
    f = np.array([math.cos(el_r) * math.cos(az_r),
                  math.cos(el_r) * math.sin(az_r),
                  math.sin(el_r)])
    right = np.cross([0.0, 0.0, 1.0], f)
    if np.linalg.norm(right) < 1e-8:
        right = np.array([1.0, 0.0, 0.0])
    right /= np.linalg.norm(right)
    up_s = np.cross(f, right)

    P = tris.reshape(-1, 3)
    sx = P @ right
    sy = P @ up_s
    sd = P @ f
    m = margin * ss
    scale = min((Ws - 2 * m) / max(np.ptp(sx), 1e-9), (Hs - 2 * m) / max(np.ptp(sy), 1e-9))
    px = (sx - (sx.min() + sx.max()) / 2.0) * scale + Ws / 2.0
    py = -(sy - (sy.min() + sy.max()) / 2.0) * scale + Hs / 2.0
    px, py = px.reshape(-1, 3), py.reshape(-1, 3)
    dep = sd.reshape(-1, 3)

    # fondo con degradado vertical
    yy = np.linspace(0.0, 1.0, Hs)[:, None, None]
    img = np.array(bg_top, dtype=np.float64)[None, None, :] * (1 - yy) + \
        np.array(bg_bot, dtype=np.float64)[None, None, :] * yy
    img = np.broadcast_to(img, (Hs, Ws, 3)).copy()

    # iluminación (dos luces) con normales orientadas hacia la cámara
    n = np.cross(tris[:, 1] - tris[:, 0], tris[:, 2] - tris[:, 0])
    nl = np.linalg.norm(n, axis=1, keepdims=True)
    nl[nl == 0] = 1.0
    n /= nl
    sign = np.where((n @ f) < 0, -1.0, 1.0)[:, None]
    n *= sign
    zsgn = 1.0 if el >= 0 else -1.0          # luz desde el mismo lado que mira la cámara
    L1 = f * 0.60 + up_s * 0.60 * zsgn - right * 0.45
    L1 /= np.linalg.norm(L1)
    L2 = f * 0.25 - right * 0.80 + up_s * 0.05 * zsgn
    L2 /= np.linalg.norm(L2)
    shade = 0.46 + 0.58 * np.clip(n @ L1, 0.0, 1.0) + 0.10 * np.clip(n @ L2, 0.0, 1.0)
    shade = np.clip(shade, 0.0, 1.18)
    col = np.clip(cols * shade[:, None], 0, 255)

    zbuf = np.full((Hs, Ws), -1e30, dtype=np.float64)
    for i in range(len(tris)):
        x, y = px[i], py[i]
        x0 = max(int(math.floor(x.min())) - 1, 0)
        x1 = min(int(math.ceil(x.max())) + 1, Ws - 1)
        y0 = max(int(math.floor(y.min())) - 1, 0)
        y1 = min(int(math.ceil(y.max())) + 1, Hs - 1)
        if x1 < x0 or y1 < y0:
            continue
        den = (y[1] - y[2]) * (x[0] - x[2]) + (x[2] - x[1]) * (y[0] - y[2])
        if abs(den) < 1e-9:
            continue
        gx = (np.arange(x0, x1 + 1, dtype=np.float64) + 0.5)[None, :]
        gy = (np.arange(y0, y1 + 1, dtype=np.float64) + 0.5)[:, None]
        w0 = ((y[1] - y[2]) * (gx - x[2]) + (x[2] - x[1]) * (gy - y[2])) / den
        w1 = ((y[2] - y[0]) * (gx - x[2]) + (x[0] - x[2]) * (gy - y[2])) / den
        w2 = 1.0 - w0 - w1
        inside = (w0 >= -1e-4) & (w1 >= -1e-4) & (w2 >= -1e-4)
        if not inside.any():
            continue
        d = w0 * dep[i, 0] + w1 * dep[i, 1] + w2 * dep[i, 2]
        zreg = zbuf[y0:y1 + 1, x0:x1 + 1]
        ireg = img[y0:y1 + 1, x0:x1 + 1]
        mask = inside & (d > zreg)
        if mask.any():
            ireg[mask] = col[i]
            zreg[mask] = d[mask]

    out = Image.fromarray(np.clip(img, 0, 255).astype(np.uint8))
    return out.resize((W, H), Image.Resampling.LANCZOS)


# --------------------------------------------------------------------------
#  Escenas 3D
# --------------------------------------------------------------------------
def build_pcb_scene():
    """PCB (verde) con dedos USB, PAD táctil y componentes principales."""
    tris, cols = [], []
    bx0, bx1 = X_MIN - XC, X_MAX - XC
    by0, by1 = Y_MIN - YC, Y_MAX - YC
    box(tris, cols, bx0, bx1, by0, by1, 0.0, BOARD_T,
        side=(17, 68, 49), top=(28, 104, 73), bottom=(20, 80, 57))

    def top_quad(Xa, Xb, Ya, Yb, z, col):
        quad(tris, cols, [(Xa - XC, Ya - YC, z), (Xb - XC, Ya - YC, z),
                          (Xb - XC, Yb - YC, z), (Xa - XC, Yb - YC, z)], col)

    # ranura de la PCB (mancha oscura; en la realidad es un hueco)
    top_quad(SLOT_X0, SLOT_X1, SLOT_Y0, SLOT_Y1, BOARD_T + 0.004, (9, 30, 22))
    # PAD táctil expuesto
    top_quad(TP_X0, TP_X1, TP_Y0, TP_Y1, BOARD_T + 0.008, GOLD_PAD)
    # dedos USB
    for _, yc, hw, xend in PADS:
        top_quad(PAD_X0, xend, yc - hw / 2.0, yc + hw / 2.0, BOARD_T + 0.012, (232, 177, 66))
    # U1 (QFN 3x3 aprox.)
    ux, uy = 10.414 - XC, -8.509 - YC
    box(tris, cols, ux - 1.5, ux + 1.5, uy - 1.5, uy + 1.5, BOARD_T, BOARD_T + 0.85,
        side=(30, 30, 34), top=(52, 52, 58))
    # R1, C1, C2 aprox. (1,6 x 0,8 mm)
    for comp_y, cside, ctop in [(-5.334, (34, 34, 38), (48, 48, 52)),
                                (-4.064, (150, 108, 78), (180, 136, 100)),
                                (-2.794, (150, 108, 78), (180, 136, 100))]:
        cx, cy = 10.922 - XC, comp_y - YC
        box(tris, cols, cx - 0.8, cx + 0.8, cy - 0.4, cy + 0.4, BOARD_T, BOARD_T + 0.45,
            side=cside, top=ctop)

    return np.asarray(tris, dtype=np.float64), np.asarray(cols, dtype=np.float64)


def scene_backer(path, col=(245, 148, 42)):
    T = load_stl(path)
    C = np.tile(np.asarray(col, dtype=np.float64), (len(T), 1))
    return T, C


def scene_assembled(path, col=(245, 148, 42)):
    tb, cb = build_pcb_scene()
    T, C = scene_backer(path, col)
    T2 = T.copy()
    T2[:, :, 2] = -T2[:, :, 2]        # cara Z=0 del STL pegada a la cara inferior (z=0)
    return np.vstack([tb, T2]), np.vstack([cb, C])


def caption_panel(img, title, sub):
    W, H = img.size
    strip = 74
    out = Image.new("RGB", (W, H + strip), (14, 20, 27))
    out.paste(img, (0, 0))
    d = ImageDraw.Draw(out)
    ft = fit_font(d, title, 21, True, W - 32)
    fs = fit_font(d, sub, 14, False, W - 32)
    d.text((16, H + 9), title, font=ft, fill=(244, 247, 250))
    d.text((16, H + 40), sub, font=fs, fill=(170, 184, 198))
    return out


def hstack(imgs, gap=14, bg=(10, 14, 19)):
    H = max(im.height for im in imgs)
    W = sum(im.width for im in imgs) + gap * (len(imgs) - 1)
    out = Image.new("RGB", (W, H), bg)
    x = 0
    for im in imgs:
        out.paste(im, (x, 0))
        x += im.width + gap
    return out


def generar_vistas_3d():
    p_simple = os.path.join(HERE, f"lengueta_usb_t{int(round(T_DEF * 100)):03d}.stl")
    p_cuerpo = os.path.join(HERE, f"cuerpo_usb_t{int(round(T_DEF * 100)):03d}.stl")

    # --- piezas: lengüeta simple y cuerpo, misma cámara ---------------
    T, C = scene_backer(p_simple)
    im_a = render(T, C, 880, 820, az=-62, el=32, margin=50)
    cap_a = caption_panel(
        im_a,
        f"A · Lengüeta simple  (t = {es(T_DEF)} mm)",
        f"Solo la zona de inserción (12,10 × 11,64 mm) · total con PCB y cinta ≈ {es(BOARD_T + TAPE + T_DEF)} mm")

    T, C = scene_backer(p_cuerpo)
    im_b = render(T, C, 880, 820, az=-62, el=32, margin=50)
    cap_b = caption_panel(
        im_b,
        f"B · Cuerpo con empuñadura  (t = {es(T_DEF)} · tb = {es(TB_DEF)} mm)",
        f"Cubre casi toda la cara inferior · inserción ≈ {es(BOARD_T + TAPE + T_DEF)} mm · "
        f"empuñadura ≈ {es(BOARD_T + TAPE + TB_DEF)} mm")
    hstack([cap_a, cap_b]).save(os.path.join(HERE, "vista_piezas_3d.png"))

    # --- montaje: cara superior y cara inferior ------------------------
    T, C = scene_assembled(p_cuerpo)
    im_top = render(T, C, 880, 820, az=-58, el=40, margin=48)
    cap_top = caption_panel(
        im_top,
        "Montaje · cara superior (dedos USB y PAD táctil)",
        "El respaldo naranja va pegado debajo: no tapa ni toca los dedos dorados.")

    im_bot = render(T, C, 880, 820, az=-58, el=-32, margin=48)
    cap_bot = caption_panel(
        im_bot,
        "Montaje · cara inferior (respaldo pegado)",
        f"Cuerpo t = {es(T_DEF)} + tb = {es(TB_DEF)} mm · ranura de la PCB conservada · "
        f"empuñadura ≈ {es(BOARD_T + TAPE + TB_DEF)} mm")
    hstack([cap_top, cap_bot]).save(os.path.join(HERE, "montaje_3d.png"))


# --------------------------------------------------------------------------
#  Plano 2D acotado
# --------------------------------------------------------------------------
def generar_plano():
    W, H = 1680, 1136
    img = Image.new("RGB", (W, H), CANVAS)
    dr = ImageDraw.Draw(img)

    # ------------------------------ cabecera --------------------------------
    dr.text((40, 20), "Lengüeta / respaldo impreso en 3D para la PCB-USB CH32X035F8U6",
            font=font(30, True), fill=INK)
    dr.text((40, 62),
            "Cotas en mm · PCB 21,844 × 11,938 mm · espesor de PCB 1,60 mm (supuesto) · "
            "STL ya orientado para imprimir",
            font=font(16), fill=MUTED)

    # ------------------------------ panel izq. ------------------------------
    dr.rounded_rectangle([36, 100, 820, 1030], radius=16, fill=PANEL, outline=PANEL_LINE, width=2)
    dr.text((56, 112), "Vista en planta (desde arriba)", font=font(20, True), fill=INK)

    S = 35.0
    cx, ytop = 404.0, 176.0

    def P(X, Y):
        return cx + (Y - YC) * S, ytop + (X_MAX - X) * S

    def px_of_X(X):
        return ytop + (X_MAX - X) * S

    def px_of_Y(Y):
        return cx + (Y - YC) * S

    # PCB
    bx0, bx1 = px_of_Y(Y_MIN), px_of_Y(Y_MAX)
    by0, by1 = px_of_X(X_MAX), px_of_X(X_MIN)
    dr.rectangle([bx0, by0, bx1, by1], fill=GREEN_F, outline=GREEN_D, width=3)

    # PAD táctil (redondeado), chips, U1
    tx0, tx1 = px_of_Y(TP_Y0), px_of_Y(TP_Y1)
    ty0, ty1 = px_of_X(TP_X1), px_of_X(TP_X0)
    dr.rounded_rectangle([tx0, ty0, tx1, ty1], radius=1.0 * S, fill=GOLD_PAD,
                         outline=(156, 118, 58), width=2)
    for comp_y, col_ in [(-5.334, (46, 46, 52)), (-4.064, (156, 112, 80)), (-2.794, (156, 112, 80))]:
        ccx, ccy = px_of_Y(comp_y), px_of_X(10.922)
        dr.rounded_rectangle([ccx - 0.4 * S, ccy - 0.8 * S, ccx + 0.4 * S, ccy + 0.8 * S],
                             radius=5, fill=col_, outline=(40, 40, 44), width=1)
    ux0, ux1 = px_of_Y(-10.009), px_of_Y(-7.009)
    uy0, uy1 = px_of_X(11.914), px_of_X(8.914)
    dr.rounded_rectangle([ux0, uy0, ux1, uy1], radius=7, fill=U1C, outline=(24, 24, 28), width=2)

    # dedos USB (cara superior)
    for name, yc, hw, xend in PADS:
        x0p, x1p = px_of_Y(yc - hw / 2), px_of_Y(yc + hw / 2)
        y0p, y1p = px_of_X(xend), px_of_X(PAD_X0)
        dr.rounded_rectangle([x0p, y0p, x1p, y1p], radius=4, fill=GOLD,
                             outline=GOLD_D, width=2)

    # --- superposición naranja del respaldo (recortada a su huella) --------
    rx0, rx1 = px_of_Y(YC - HW), px_of_Y(YC + HW)
    ry0 = px_of_X(X_TIP)               # punta del respaldo (arriba)
    ry1 = px_of_X(X_BACK)              # extremo trasero del cuerpo (abajo)
    y_thin_back = px_of_X(X_THIN)
    y_grip_start = px_of_X(X_GRIP)
    backer_pts = rrect_pts(rx0, ry0, rx1, ry1, (R_TIP * S, R_TIP * S, R_BACK * S, R_BACK * S))

    mask = Image.new("L", (W, H), 0)
    fill_poly(ImageDraw.Draw(mask), backer_pts, 255)
    ov = Image.new("RGBA", (W, H), (0, 0, 0, 0))
    od = ImageDraw.Draw(ov)
    fill_poly(od, backer_pts, ORANGE_F + (44,))                        # toda la huella
    od.rectangle([rx0, y_grip_start, rx1, ry1], fill=ORANGE_F + (48,))  # empuñadura
    od.rectangle([rx0, y_thin_back, rx1, y_grip_start], fill=ORANGE_F + (22,))  # transición
    ov.putalpha(ImageChops.multiply(ov.getchannel("A"), mask))
    img = Image.alpha_composite(img.convert("RGBA"), ov).convert("RGB")
    dr = ImageDraw.Draw(img)
    stroke_poly(dr, backer_pts, ORANGE, width=4)

    # ranura pasante (queda abierta también en el respaldo del cuerpo)
    sx0, sx1 = px_of_Y(SLOT_Y0), px_of_Y(SLOT_Y1)
    sy0, sy1 = px_of_X(SLOT_X1), px_of_X(SLOT_X0)
    dr.rounded_rectangle([sx0, sy0, sx1, sy1], radius=SLOT_R * S, fill=(250, 251, 252),
                         outline=(72, 82, 92), width=2)

    # --- etiquetas sobre el dibujo ------------------------------------------
    for name, yc, hw, xend in PADS:
        dr.text((px_of_Y(yc), px_of_X(PAD_X0) - 15), name, font=font(15, True),
                fill=(108, 72, 12), anchor="mb", align="center")
    dr.text((px_of_Y(-6.68), px_of_X(PAD_X0) - 36), "dedos USB (cara superior)",
            font=font(13), fill=(120, 92, 40), anchor="mm")

    dr.text(((ux0 + ux1) / 2, (uy0 + uy1) / 2), "U1", font=font(16, True),
            fill=(248, 248, 250), anchor="mm")
    text_pill(img, ((tx0 + tx1) / 2 - 64, (ty0 + ty1) / 2 + 34), "PAD táctil\n(PA0)",
              font(15, True), fill=(88, 60, 24), bg=(255, 250, 240), pad=(8, 5), outline=(205, 180, 140))
    text_pill(img, (px_of_Y(-4.0), px_of_X(6.25)), "empuñadura\n2,80 mm",
              font(15, True), fill=ORANGE_D, bg=(255, 250, 242), pad=(9, 6), outline=(225, 160, 95))
    text_pill(img, (px_of_Y(-6.7), px_of_X(15.75)),
              "lengüeta fina  t = 0,40 mm\n(aquí entra en el puerto USB)",
              font(15, True), fill=ORANGE_D, bg=(255, 250, 242), pad=(9, 6), outline=(225, 160, 95))

    # --- cotas ---------------------------------------------------------------
    # ancho PCB (arriba)
    dr.line([(bx0, by0 - 2), (bx0, 158)], fill=GREEN_D, width=1)
    dr.line([(bx1, by0 - 2), (bx1, 158)], fill=GREEN_D, width=1)
    dim_h(dr, bx0, bx1, 164, col=GREEN_D)
    bb = dr.textbbox(((bx0 + bx1) / 2, 159), "PCB 11,94", font=font(15, True), anchor="ms")
    dr.rounded_rectangle([bb[0] - 7, bb[1] - 3, bb[2] + 7, bb[3] + 3], radius=5, fill=PANEL)
    dr.text(((bx0 + bx1) / 2, 159), "PCB 11,94", font=font(15, True), fill=GREEN_D, anchor="ms")

    # largo PCB (izquierda)
    xd = 112
    dr.line([(bx0 - 2, by0), (xd - 8, by0)], fill=GREEN_D, width=1)
    dr.line([(bx0 - 2, by1), (xd - 8, by1)], fill=GREEN_D, width=1)
    dim_v(dr, xd, by0, by1, col=GREEN_D)
    text_rot(img, (xd - 16, (by0 + by1) / 2), "PCB 21,84", font(15, True), fill=GREEN_D, bg=PANEL, pad=3)

    # ancho del respaldo (abajo)
    yd = 974
    dr.line([(rx0, by1 - 2), (rx0, yd + 8)], fill=ORANGE, width=1)
    dr.line([(rx1, by1 - 2), (rx1, yd + 8)], fill=ORANGE, width=1)
    dim_h(dr, rx0, rx1, yd, col=ORANGE)
    dr.text(((rx0 + rx1) / 2, yd + 9), "respaldo 11,64  (0,15 mm de margen por lado)",
            font=font(14, True), fill=ORANGE_D, anchor="ma")

    # inserción fina (derecha, junto a la PCB)
    xd1 = 654
    dr.line([(bx1 + 2, by0), (xd1 + 8, by0)], fill=ORANGE, width=1)
    dr.line([(rx1 + 2, y_thin_back), (xd1 + 8, y_thin_back)], fill=ORANGE, width=1)
    dim_v(dr, xd1, by0, y_thin_back, col=ORANGE)
    text_rot(img, (xd1 + 18, (by0 + y_thin_back) / 2), "inserción fina 12,28",
             font(15, True), fill=ORANGE_D, bg=PANEL, pad=4)

    # largo total del respaldo (derecha, más afuera)
    xd2 = 742
    dr.line([(rx1 + 2, ry0), (xd2 + 8, ry0)], fill=ORANGE, width=1)
    dr.line([(rx1 + 2, ry1), (xd2 + 8, ry1)], fill=ORANGE, width=1)
    dim_v(dr, xd2, ry0, ry1, col=ORANGE)
    text_rot(img, (xd2 + 18, (ry0 + ry1) / 2), "respaldo 21,51",
             font(15, True), fill=ORANGE_D, bg=PANEL, pad=4)

    # ------------------------------ panel derecho ---------------------------
    dr.rounded_rectangle([848, 100, 1644, 1030], radius=16, fill=PANEL, outline=PANEL_LINE, width=2)
    dr.text((870, 112), "Sección longitudinal (Z exagerado para ver el perfil)",
            font=font(20, True), fill=INK)

    XS, ZS = 30.0, 42.0
    SX0 = 870.0

    def sx_of(X):
        return SX0 + (X - X_MIN) * XS

    tipx = sx_of(X_MAX)

    def seccion(y_top, t_val, tb_val, con_cuerpo, titulo):
        dr.text((870, y_top - 32), titulo, font=font(17, True), fill=INK)
        yb = y_top + BOARD_T * ZS
        # PCB
        dr.rectangle([SX0, y_top, tipx, yb], fill=GREEN_F, outline=GREEN_D, width=2)
        # tira dorada de los dedos en la cara superior
        dr.line([(sx_of(PAD_X0), y_top), (sx_of(24.779), y_top)], fill=GOLD, width=5)
        # respaldo
        x0r = sx_of(X_BACK if con_cuerpo else X_THIN)
        x0g = sx_of(X_GRIP)
        xt = sx_of(X_THIN)
        xr = sx_of(X_TIP)
        xramp = sx_of(X_TIP - RAMP_LEN)
        y_fin = yb + t_val * ZS
        y_grip = yb + tb_val * ZS
        y_ramp = yb + T_TIP * ZS
        poly = [(x0r, yb), (x0r, y_grip if con_cuerpo else y_fin)]
        if con_cuerpo:
            poly += [(x0g, y_grip), (xt, y_fin)]
        else:
            poly += [(x0r, y_fin)]
        poly += [(xramp, y_fin), (xr, y_ramp), (xr, yb)]
        fill_poly(dr, poly, (245, 163, 78))
        stroke_poly(dr, poly, ORANGE_D, width=3)

        # etiquetas
        dr.text((sx_of(7.2), y_top + 0.8 * ZS), "PCB 1,60", font=font(14, True),
                fill=GREEN_D, anchor="mm")
        if con_cuerpo:
            dr.multiline_text(((x0r + x0g) / 2, (yb + y_grip) / 2), "empuñadura\n2,80 mm",
                              font=font(15, True), fill=(96, 42, 6), anchor="mm", align="center", spacing=3)
            dr.multiline_text(((x0g + xt) / 2 - 20, y_grip + 12), "transición\n1,3 mm",
                              font=font(13), fill=MUTED, anchor="ma", align="center", spacing=2)
            dr.text((xt + 34, y_fin + 7), "lengüeta fina 0,40 mm", font=font(14, True),
                    fill=ORANGE_D, anchor="la")
        else:
            dr.text((x0r + 20, y_fin + 7), "lengüeta 0,40 mm", font=font(14, True),
                    fill=ORANGE_D, anchor="la")

        # cota de espesor total
        xdim = 1562
        dr.line([(tipx + 2, y_top), (xdim + 8, y_top)], fill=INK, width=1)
        dr.line([(xr + 2, y_grip if con_cuerpo else y_fin), (xdim + 8, y_grip if con_cuerpo else y_fin)],
                fill=INK, width=1)
        dim_v(dr, xdim, y_top, y_grip if con_cuerpo else y_fin, col=INK)
        total = BOARD_T + TAPE + (tb_val if con_cuerpo else t_val)
        dr.multiline_text((xdim + 10, (y_top + (y_grip if con_cuerpo else y_fin)) / 2),
                          f"{es(total)}\nmm", font=font(16, True), fill=INK, anchor="lm",
                          align="left", spacing=2)
        return y_top, (y_grip if con_cuerpo else y_fin)

    seccion(182, T_DEF, TB_DEF, False,
            "A · Lengüeta simple  —  solo la zona de inserción")
    seccion(344, T_DEF, TB_DEF, True,
            "B · Cuerpo con empuñadura  —  recomendado para grosor USB")

    # ------------------------------ tarjeta de datos ------------------------
    cx0, cy0, cx1, cy1 = 866, 574, 1626, 1010
    dr.rounded_rectangle([cx0, cy0, cx1, cy1], radius=12, fill=CARD, outline=PANEL_LINE, width=2)
    tx = cx0 + 18
    maxw = cx1 - tx - 16
    y = cy0 + 14

    def line(text, size=14, bold=False, fill=INK, gap=23):
        nonlocal y
        dr.text((tx, y), text, font=fit_font(dr, text, size, bold, maxw), fill=fill)
        y += gap

    line(f"Espesor total = PCB 1,60* + cinta {es(TAPE)} + impresión", 16, True, gap=27)
    line(f"Inserción — t = 0,30 → 1,95 mm  ·  t = 0,40 → 2,05 mm", 15, True, gap=22)
    line("               t = 0,50 → 2,15 mm  ·  t = 0,60 → 2,25 mm", 15, True, gap=25)
    line(f"Empuñadura — tb = 2,80 mm → 4,45 mm  (objetivo USB-A ≈ 4,5 mm)", 15, True, fill=ORANGE_D, gap=22)
    dr.line([(tx, y), (cx1 - 18, y)], fill=PANEL_LINE, width=1)
    y += 8
    line("Objetivo: lengua USB-A ≈ 2,0 mm (válido 1,9–2,2) · carcasa USB-A ≈ 4,5 mm.", 14, False, MUTED, 22)
    line("La lengüeta fina mide 12,28 mm desde la punta; la empuñadura completa empieza a 13,58 mm.", 14, False, INK, 22)
    line("Si el marco del puerto es grueso y la empuñadura choca, usar la variante «lengüeta»", 14, False, MUTED, 21)
    line("o lijar la transición: la empuñadura no debe entrar en el puerto.", 14, False, MUTED, 22)
    dr.line([(tx, y), (cx1 - 18, y)], fill=PANEL_LINE, width=1)
    y += 8
    line("Impresión: capa 0,10 mm · 100 % relleno · sin soportes · PLA o PETG · cara Z=0 en la cama.", 14, True, INK, 22)
    line("* Espesor de PCB 1,60 mm supuesto: no consta en los Gerbers; medir con calibre.", 14, False, MUTED, 22)
    line("Si la PCB mide otra cosa:  t = 2,05 − e_PCB − cinta;   tb = 4,45 − e_PCB − cinta.", 14, False, INK, 22)
    line("La ranura de la PCB (X 4,70–8,00 · Y −11,81 a −10,80) queda pasante en la variante cuerpo.", 14, False, MUTED, 22)
    line("Los STL van en mm y ya orientados para imprimir (cara de pegado Z=0 sobre la cama).", 14, False, MUTED, 22)
    line("No pegar nada sobre los dedos dorados; el respaldo solo toca la cara inferior (plano GND).", 14, False, MUTED, 22)

    # ------------------------------ notas al pie ----------------------------
    notes = [
        "Naranja = respaldo impreso (cara inferior, sobre el plano GND enmascarado). No cubre ni toca los dedos dorados, que están en la cara superior.",
        "El respaldo queda 0,15 mm dentro por cada lado y su punta 0,18 mm antes del borde USB; el cuerpo llega hasta 0,15 mm del borde trasero.",
        "Rampa delantera de 0,80 mm (de t a 0,18 mm) para facilitar la entrada; la ranura de la PCB se mantiene abierta en la variante cuerpo.",
    ]
    for i, n in enumerate(notes):
        dr.text((40, 1048 + i * 24), n, font=font(14), fill=(64, 76, 88))

    img.save(os.path.join(HERE, "plano_lengueta.png"))


# --------------------------------------------------------------------------
#  Comprobaciones y programa principal
# --------------------------------------------------------------------------
def comprobar():
    ok = True
    files = [f"lengueta_usb_t{tt:03d}.stl" for tt in (30, 40, 50, 60)] + \
            [f"cuerpo_usb_t{tt:03d}.stl" for tt in (40, 50, 60)]
    infos = {}
    print("STL:")
    for fn in files:
        path = os.path.join(HERE, fn)
        if not os.path.exists(path):
            print("  FALTA", fn)
            ok = False
            continue
        info = stl_info(path)
        infos[fn] = info
        print(f"  {fn:24s} {info['size'][0]:6.2f} x {info['size'][1]:5.2f} x {info['size'][2]:4.2f} mm"
              f"  tris={info['n']:4d}  vol={info['vol']:6.1f} mm3  cerrada={info['closed']}")
        if not info["closed"]:
            ok = False

    def expect(cond, msg):
        nonlocal ok
        print(("  OK   " if cond else "  FALLO ") + msg)
        if not cond:
            ok = False

    print("Geometria clave:")
    for tt in (30, 40, 50, 60):
        T = load_stl(os.path.join(HERE, f"lengueta_usb_t{tt:03d}.stl"))
        t = tt / 100.0
        expect(abs(top_at(T, 20.0, -6.68) - t) < 1e-6, f"lengueta t={t:.2f}: espesor {top_at(T, 20.0, -6.68):.3f} en zona de dedos")
        expect(top_at(T, 12.0, -6.68) is None, f"lengueta t={t:.2f}: no tapa la zona trasera (X=12)")
        expect(top_at(T, 25.65, -6.68) is None, f"lengueta t={t:.2f}: punta 0,18 mm antes del borde PCB")
    for tt in (40, 50, 60):
        T = load_stl(os.path.join(HERE, f"cuerpo_usb_t{tt:03d}.stl"))
        t = tt / 100.0
        expect(abs(top_at(T, 20.0, -6.68) - t) < 1e-6, f"cuerpo t={t:.2f}: lengueta fina {top_at(T, 20.0, -6.68):.3f}")
        expect(abs(top_at(T, 6.0, -6.68) - TB_DEF) < 1e-6, f"cuerpo t={t:.2f}: empunadura {top_at(T, 6.0, -6.68):.3f}")
        expect(top_at(T, (SLOT_X0 + SLOT_X1) / 2, (SLOT_Y0 + SLOT_Y1) / 2) is None,
               f"cuerpo t={t:.2f}: ranura de la PCB abierta")
        z1, z2 = top_at(T, 12.55, -6.68), top_at(T, 13.05, -6.68)
        expect(z1 is not None and z2 is not None and TB_DEF > z1 > z2 > t,
               f"cuerpo t={t:.2f}: transicion decreciente ({TB_DEF:.2f} -> {z1:.2f} -> {z2:.2f} -> {t:.2f})")

    # el extremo trasero de la lengüeta simple y el cuerpo
    if "lengueta_usb_t040.stl" in infos:
        i = infos["lengueta_usb_t040.stl"]
        expect(abs(i["size"][0] - (X_TIP - X_THIN)) < 0.02, f"largo lengueta simple = {i['size'][0]:.3f} mm (esperado {X_TIP - X_THIN:.3f})")
    if "cuerpo_usb_t040.stl" in infos:
        i = infos["cuerpo_usb_t040.stl"]
        expect(abs(i["size"][0] - (X_TIP - X_BACK)) < 0.02, f"largo cuerpo = {i['size'][0]:.3f} mm (esperado {X_TIP - X_BACK:.3f})")
        expect(abs(i["mx"][2] - TB_DEF) < 1e-6 and abs(i["mn"][2]) < 1e-9, "cuerpo: Z de 0 a 2,80 (orientado para imprimir)")

    print("RESULTADO:", "TODO OK" if ok else "HAY FALLOS")
    return ok


def main():
    if not comprobar():
        raise SystemExit(1)
    generar_plano()
    generar_vistas_3d()
    print("Imágenes generadas: plano_lengueta.png, vista_piezas_3d.png, montaje_3d.png")


if __name__ == "__main__":
    main()
