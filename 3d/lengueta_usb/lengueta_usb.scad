// ============================================================================
//  lengueta_usb.scad - respaldo impreso en 3D para la PCB-USB CH32X035F8U6
// ----------------------------------------------------------------------------
//  Dos variantes:
//    modo_cuerpo = false -> "lengueta": solo la zona que entra en el puerto.
//    modo_cuerpo = true  -> "cuerpo":  lengueta fina + empunadura trasera gruesa.
//
//  Ejes: X = hacia la punta USB ; Y = ancho ; Z = espesor.
//  Z = 0 es la cara que se apoya en la cama y se pega a la PCB (cara inferior).
//
//  Medidas de la PCB (contorno real del Gerber, mm):
//    X 3,937 .. 25,781 (21,844)   Y -12,65251 .. -0,71451 (11,938)
//  Espesor de PCB SUPUESTO: 1,60 mm (no consta en los Gerbers; medir con calibre).
//
//  Objetivos de espesor (PCB + cinta ~0,05 + impresion):
//    Zona de insercion : 1,60 + 0,05 + 0,40 = 2,05 mm  (lengua USB-A ~2,0 mm)
//                        con t = 0,50 -> 2,15 mm
//    Empunadura (cuerpo): 1,60 + 0,05 + 2,80 = 4,45 mm  (conector USB-A ~4,5)
//
//  Imprimir: capa 0,10 mm, 100 % relleno, sin soportes, brim 3-5 mm.
//  El STL ya esta orientado para imprimir (cara Z=0 en la cama).
// ============================================================================

$fn = 96;

/* ------------------------------- parametros ------------------------------- */
modo_cuerpo     = false; // false = lengueta simple; true = con empunadura gruesa
t               = 0.40;  // espesor de la parte fina (0,30 / 0,40 / 0,50 / 0,60)
tb              = 2.80;  // espesor de la empunadura (solo modo_cuerpo)
conservar_ranura = true; // hueco pasante para la ranura de la PCB (solo modo_cuerpo)

/* --------------------------- PCB real (en mm) ----------------------------- */
X_MIN = 3.937;     X_MAX = 25.781;    // largo 21,844
Y_MIN = -12.65251; Y_MAX = -0.71451;  // ancho 11,938
XC = (X_MIN + X_MAX) / 2;             // 14,859
YC = (Y_MIN + Y_MAX) / 2;             // -6,68351

inset   = 0.15;                         // margen lateral por lado
hw      = (Y_MAX - Y_MIN) / 2 - inset;  // 5,819 -> ancho 11,638
x_tip   = 25.60;                        // punta: 0,181 mm antes de la PCB
r_back  = 0.80;                         // radio esquinas traseras
r_tip   = 0.90;                         // radio esquinas delanteras

/* ------------------------------ parte fina -------------------------------- */
ramp_len = 0.80;   // rampa delantera que baja de t a t_tip
t_tip    = 0.18;   // espesor en el mismo borde delantero
x_thin   = 13.50;  // extremo trasero de la lengueta simple (12,281 mm de la punta)
x_grip   = 12.20;  // fin de la empunadura completa (13,581 mm de la punta)
x_back   = 4.087;  // extremo trasero del cuerpo (0,15 mm dentro de la PCB)

/* Ranura de la PCB (GKO): X 4,699..8,001 ; Y -11,811..-10,795 ; R 0,254 */
SLOT_X0 = 4.699; SLOT_X1 = 8.001;
SLOT_Y0 = -11.811; SLOT_Y1 = -10.795;
SLOT_R  = 0.254;

/* ------------------------------- modulos ---------------------------------- */
// Contorno en coordenadas locales del STL (centro de la PCB en 0,0)
module huella(x0, x1) {
    hull() {
        translate([x0 - XC + r_back, -(hw - r_back)]) circle(r = r_back);
        translate([x0 - XC + r_back,  (hw - r_back)]) circle(r = r_back);
        translate([x1 - XC - r_tip,  -(hw - r_tip)])  circle(r = r_tip);
        translate([x1 - XC - r_tip,   (hw - r_tip)])  circle(r = r_tip);
    }
}

// Corte de la rampa delantera: de t (en x_tip-ramp_len) a t_tip en la punta
module rampa_delantera() {
    xr = x_tip - ramp_len - XC;
    a  = atan((t - t_tip) / ramp_len);
    translate([xr, 0, t])
        rotate([0, a, 0])
            translate([0, -hw - 2, 0])
                cube([ramp_len + 2, 2 * hw + 4, 12]);
}

// Ranura de la PCB en 2D, centrada en (0,0)
module ranura_2d() {
    w = SLOT_X1 - SLOT_X0;
    h = SLOT_Y1 - SLOT_Y0;
    hull() {
        translate([-w/2 + SLOT_R, -h/2 + SLOT_R]) circle(r = SLOT_R);
        translate([ w/2 - SLOT_R, -h/2 + SLOT_R]) circle(r = SLOT_R);
        translate([ w/2 - SLOT_R,  h/2 - SLOT_R]) circle(r = SLOT_R);
        translate([-w/2 + SLOT_R,  h/2 - SLOT_R]) circle(r = SLOT_R);
    }
}

// Transicion de la empunadura (tb) a la lengueta fina (t): X de x_grip a x_thin
module transicion_empunadura() {
    xs = x_grip - XC;   // aqui el espesor es tb
    xe = x_thin - XC;   // aqui el espesor es t
    hull() {
        translate([xs - 0.01, -hw, 0]) cube([0.02, 2 * hw, tb]);
        translate([xe - 0.01, -hw, 0]) cube([0.02, 2 * hw, t]);
    }
}

module pieza() {
    difference() {
        if (modo_cuerpo) {
            union() {
                // Base fina que llega hasta la punta (toda la cara inferior)
                linear_extrude(height = t) huella(x_back, x_tip);
                // Empunadura gruesa en la parte trasera
                intersection() {
                    linear_extrude(height = tb) huella(x_back, x_tip);
                    translate([-100, -100, 0])
                        cube([100 + x_grip - XC, 200, tb + 1]);
                }
                // Rampa de bajada de tb a t
                transicion_empunadura();
            }
        } else {
            // Solo la lengueta que entra en el puerto
            linear_extrude(height = t) huella(x_thin, x_tip);
        }

        // Rampa delantera de entrada (ambas variantes)
        rampa_delantera();

        // Ranura pasante de la PCB (solo cuerpo, para no taparla)
        if (modo_cuerpo && conservar_ranura) {
            translate([(SLOT_X0 + SLOT_X1) / 2 - XC, (SLOT_Y0 + SLOT_Y1) / 2 - YC, -1])
                linear_extrude(height = tb + 2) ranura_2d();
        }
    }
}

pieza();
