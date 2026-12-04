import os
import sys
import re
import json
import shutil
import socket
import secrets
import threading
from datetime import datetime
from flask import Flask, render_template_string, request, jsonify, send_from_directory, session
from werkzeug.security import generate_password_hash, check_password_hash
from fpdf import FPDF
import pytesseract
from PIL import Image, ImageEnhance, ImageOps
import webview

pytesseract.pytesseract.tesseract_cmd = r'C:\Program Files\Tesseract-OCR\tesseract.exe'

PUERTO_WEB = 58432
PUERTO_EQUIPO = 58433

# Identificar la ruta de instalación (lectura) y la ruta de usuario (escritura)
if getattr(sys, 'frozen', False):
    APP_DIR = os.path.dirname(sys.executable)
else:
    APP_DIR = os.path.dirname(os.path.abspath(__file__))

RUTA_DOCS = os.path.join(os.path.expanduser('~'), 'Documents', 'Sistema_iSIA')

app = Flask(__name__)
app.config['UPLOAD_FOLDER'] = os.path.join(RUTA_DOCS, 'uploads')
app.config['REPORTS_FOLDER'] = os.path.join(RUTA_DOCS, 'Historial_Informes')
app.config['DATOS_FOLDER'] = os.path.join(RUTA_DOCS, 'Datos_Informes')
app.config['BACKUP_FOLDER'] = os.path.join(RUTA_DOCS, 'Respaldo_Informes')

for carpeta in [app.config['UPLOAD_FOLDER'], app.config['REPORTS_FOLDER'], app.config['DATOS_FOLDER'], app.config['BACKUP_FOLDER']]:
    os.makedirs(carpeta, exist_ok=True)

# Clave secreta persistente para sesiones independientes por dispositivo
SECRET_FILE = os.path.join(RUTA_DOCS, '.secret_key')
if os.path.exists(SECRET_FILE):
    with open(SECRET_FILE, 'r', encoding='utf-8') as f:
        app.secret_key = f.read().strip()
else:
    nueva_clave = secrets.token_hex(32)
    with open(SECRET_FILE, 'w', encoding='utf-8') as f:
        f.write(nueva_clave)
    app.secret_key = nueva_clave

LAB_FILE = os.path.join(RUTA_DOCS, 'laboratorio.json')
USUARIOS_FILE = os.path.join(RUTA_DOCS, 'usuarios.json')
TRANSMISIONES_FILE = os.path.join(RUTA_DOCS, 'transmisiones_equipo.json')
transmisiones_recibidas = []


# ==================== INICIALIZACIÓN DE CONFIGURACIÓN Y USUARIOS ====================

def cargar_laboratorio():
    """Carga laboratorio.json desde Documentos (o copia plantilla inicial si existe en APP_DIR)."""
    default_lab = {
        "nombre": "LabWork",
        "eslogan": "Laboratorio Clínico & Biología Molecular",
        "direccion": "",
        "contacto": ""
    }
    if not os.path.exists(LAB_FILE):
        plantilla_app = os.path.join(APP_DIR, 'laboratorio.json')
        if os.path.exists(plantilla_app):
            try:
                shutil.copy2(plantilla_app, LAB_FILE)
            except Exception:
                pass
        if not os.path.exists(LAB_FILE):
            try:
                with open(LAB_FILE, 'w', encoding='utf-8') as f:
                    json.dump(default_lab, f, ensure_ascii=False, indent=4)
            except Exception:
                return default_lab

    try:
        with open(LAB_FILE, 'r', encoding='utf-8') as f:
            data = json.load(f)
            return {
                "nombre": str(data.get("nombre", "") or "").strip(),
                "eslogan": str(data.get("eslogan", "") or "").strip(),
                "direccion": str(data.get("direccion", "") or "").strip(),
                "contacto": str(data.get("contacto", "") or "").strip()
            }
    except Exception:
        return default_lab


def guardar_laboratorio(datos):
    limpio = {
        "nombre": str(datos.get("nombre", "") or "").strip(),
        "eslogan": str(datos.get("eslogan", "") or "").strip(),
        "direccion": str(datos.get("direccion", "") or "").strip(),
        "contacto": str(datos.get("contacto", "") or "").strip()
    }
    with open(LAB_FILE, 'w', encoding='utf-8') as f:
        json.dump(limpio, f, ensure_ascii=False, indent=4)
    return limpio


def cargar_usuarios():
    """Carga usuarios con contraseña y migra tecnologos.json antiguos si aún no existe usuarios.json."""
    if not os.path.exists(USUARIOS_FILE):
        migrados = []
        for origen in [os.path.join(RUTA_DOCS, 'tecnologos.json'), os.path.join(APP_DIR, 'tecnologos.json')]:
            if os.path.exists(origen):
                try:
                    with open(origen, 'r', encoding='utf-8') as f:
                        lista = json.load(f)
                        if isinstance(lista, list):
                            for nom in lista:
                                nom_str = str(nom).strip()
                                if nom_str and not any(u['nombre'].lower() == nom_str.lower() for u in migrados):
                                    migrados.append({
                                        "nombre": nom_str,
                                        "password_hash": "",
                                        "creado_en": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                                    })
                except Exception:
                    pass
        guardar_usuarios(migrados)
        return migrados

    try:
        with open(USUARIOS_FILE, 'r', encoding='utf-8') as f:
            data = json.load(f)
            return data if isinstance(data, list) else []
    except Exception:
        return []


def guardar_usuarios(lista_usuarios):
    lista_ordenada = sorted(lista_usuarios, key=lambda x: x.get('nombre', '').lower())
    with open(USUARIOS_FILE, 'w', encoding='utf-8') as f:
        json.dump(lista_ordenada, f, ensure_ascii=False, indent=4)


# ==================== RECEPTOR TCP ANALIZADOR (LIS) ====================

def cargar_transmisiones():
    global transmisiones_recibidas
    try:
        if os.path.exists(TRANSMISIONES_FILE):
            with open(TRANSMISIONES_FILE, 'r', encoding='utf-8') as f:
                transmisiones_recibidas = json.load(f)
    except Exception:
        transmisiones_recibidas = []


def guardar_transmision(ip_origen, texto_crudo):
    registro = {
        "fecha": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "ip": ip_origen,
        "datos": texto_crudo
    }
    transmisiones_recibidas.insert(0, registro)
    del transmisiones_recibidas[50:]
    try:
        with open(TRANSMISIONES_FILE, 'w', encoding='utf-8') as f:
            json.dump(transmisiones_recibidas, f, ensure_ascii=False, indent=4)
    except Exception:
        pass


def iniciar_receptor_equipo():
    cargar_transmisiones()
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        srv.bind(('0.0.0.0', PUERTO_EQUIPO))
        srv.listen(5)
    except Exception:
        return

    while True:
        try:
            conn, addr = srv.accept()
            conn.settimeout(5.0)
            chunks = []
            while True:
                try:
                    data = conn.recv(4096)
                    if not data:
                        break
                    chunks.append(data)
                    if b'\x05' in data or b'\x02' in data:
                        conn.sendall(b'\x06')
                except socket.timeout:
                    break
            conn.close()

            if chunks:
                raw_bytes = b''.join(chunks)
                texto = raw_bytes.decode('utf-8', errors='replace')
                texto_limpio = re.sub(r'[\x00-\x08\x0b\x0c\x0e-\x1f]', ' ', texto).strip()
                if texto_limpio:
                    guardar_transmision(addr[0], texto_limpio)
        except Exception:
            continue


def obtener_ip_local():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "127.0.0.1"


# ==================== LÓGICA CLÍNICA, MEZCLAS Y PDF ====================

def cargar_json_estatico(nombre_archivo):
    ruta_docs = os.path.join(RUTA_DOCS, nombre_archivo)
    ruta_app = os.path.join(APP_DIR, nombre_archivo)
    ruta = ruta_docs if os.path.exists(ruta_docs) else ruta_app
    try:
        with open(ruta, 'r', encoding='utf-8') as f:
            data = json.load(f)
            if nombre_archivo == 'alergenos.json' and isinstance(data, dict):
                return {k.lower(): v for k, v in data.items()}
            return data
    except Exception:
        return {}


def limpiar_texto_pdf(texto):
    """Asegura compatibilidad con la codificación latin-1 de FPDF estándar."""
    if texto is None:
        return ""
    reemplazos = {
        '•': '-', '–': '-', '—': '-', '“': '"', '”': '"',
        '‘': "'", '’': "'", '→': '->'
    }
    s = str(texto)
    for k, v in reemplazos.items():
        s = s.replace(k, v)
    return s.encode('latin-1', 'replace').decode('latin-1')


def calcular_nivel_alergia(valor_str):
    try:
        val_clean = re.sub(r'[^\d\.]', '', str(valor_str).replace(',', '.'))
        if not val_clean:
            return "0 - Negativo (<0.35 IU/mL)"
        val = float(val_clean)

        if '<' in str(valor_str) or val < 0.35:
            return "0 - Negativo (<0.35 IU/mL)"
        elif 0.35 <= val < 0.70:
            return "1 - Muy Bajo (0.35 - 0.70 IU/mL)"
        elif 0.70 <= val < 3.50:
            return "2 - Bajo (0.70 - 3.50 IU/mL)"
        elif 3.50 <= val < 17.50:
            return "3 - Moderado (3.50 - 17.50 IU/mL)"
        elif 17.50 <= val < 50.00:
            return "4 - Alto (17.50 - 50.00 IU/mL)"
        elif 50.00 <= val <= 100.00:
            return "5 - Muy Alto (50.00 - 100.00 IU/mL)"
        else:
            return "6 - Positivo Alto (>100 IU/mL)"
    except Exception:
        return "No determinado"


def extraer_numero(valor_str):
    val_clean = re.sub(r'[^\d\.]', '', str(valor_str).replace(',', '.'))
    try:
        return float(val_clean)
    except Exception:
        return 0.0


def construir_item_resultado(cod, val_raw, diccionario_alergenos):
    cod_low = cod.strip().lower()
    val_limpio = str(val_raw).strip() or "<0.35"
    val_sin_unidad = val_limpio.replace('IU/mL', '').strip()
    val_fmt = val_limpio if ('IU' in val_limpio) else f"{val_sin_unidad} IU/mL"
    nivel = calcular_nivel_alergia(val_sin_unidad)

    info_alergeno = diccionario_alergenos.get(cod_low, f"Código {cod.upper()}")
    if isinstance(info_alergeno, list):
        componentes = [str(x).strip() for x in info_alergeno if str(x).strip()]
    else:
        componentes = [str(info_alergeno).strip()]

    return {
        'codigo': cod.upper(),
        'componentes': componentes,
        'valor_raw': val_sin_unidad,
        'resultado': val_fmt,
        'nivel': nivel
    }


def consolidar_resultados(lista_resultados):
    """Consolida alérgenos/mezclas repetidos entre 2 paneles; si difieren, promedia y genera aviso."""
    consolidados = {}
    avisos = []

    for item in lista_resultados:
        comps = item.get('componentes') or [item.get('nombre', '')]
        clave = (item['codigo'].upper(), tuple(c.lower() for c in comps))

        if clave not in consolidados:
            copia = item.copy()
            copia['componentes'] = list(comps)
            consolidados[clave] = copia
        else:
            prev = consolidados[clave]
            res1 = prev.get('valor_raw') or prev['resultado'].replace('IU/mL', '').strip()
            res2 = item.get('valor_raw') or item['resultado'].replace('IU/mL', '').strip()

            num1 = extraer_numero(res1)
            num2 = extraer_numero(res2)
            ambos_menor = ('<' in res1) and ('<' in res2)
            ninguno_menor = ('<' not in res1) and ('<' not in res2)

            concordantes = (abs(num1 - num2) < 0.001) and (ambos_menor or ninguno_menor)

            if not concordantes:
                promedio = (num1 + num2) / 2.0
                val_prom_str = f"{promedio:.2f}"
                prev['valor_raw'] = val_prom_str
                prev['resultado'] = f"{val_prom_str} IU/mL"
                prev['nivel'] = calcular_nivel_alergia(val_prom_str)
                etiqueta = " / ".join(comps[:3]) + ("..." if len(comps) > 3 else "")
                avisos.append(
                    f"[{item['codigo']}] {etiqueta}: valores discordantes ({res1} vs {res2}) → promediado a {val_prom_str} IU/mL"
                )

    return list(consolidados.values()), avisos


def procesar_texto_ocr(texto, diccionario_alergenos, perfiles_dict, perfil_manual=None):
    resultados = []
    match_fecha = re.search(r'Test Time:\s*([\d]{4}-[\d]{2}-[\d]{2}\s+[\d]{2}:[\d]{2}:[\d]{2})', texto, re.IGNORECASE)
    fecha_muestra = match_fecha.group(1) if match_fecha else datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    match_perfil = re.search(r'Test Items:\s*([A-Za-z0-9\-]+)', texto, re.IGNORECASE)
    perfil_detectado = match_perfil.group(1).strip() if match_perfil else None
    perfil_final = perfil_manual if perfil_manual else perfil_detectado

    valores_extraidos = []
    for linea in texto.splitlines():
        linea_limpia = linea.strip()
        if not linea_limpia:
            continue
        match_val = re.search(r'([<>]?\s*\d+[\.,]\d+|>\s*\d+)', linea_limpia)
        if match_val and any(kw in linea_limpia for kw in ['Negative', 'Positive', 'Level', '0', '1', '2', '3', '4', '5', '6']) and 'Test' not in linea_limpia and 'IU/mL' not in linea_limpia:
            valores_extraidos.append(match_val.group(1).replace(' ', '').replace(',', '.'))

    if perfil_final and perfil_final in perfiles_dict:
        for i, cod in enumerate(perfiles_dict[perfil_final]['codigos']):
            val = valores_extraidos[i] if i < len(valores_extraidos) else "<0.35"
            resultados.append(construir_item_resultado(cod, val, diccionario_alergenos))
    else:
        for i, val in enumerate(valores_extraidos):
            cod_gen = f"ITEM-{i+1:02d}"
            resultados.append({
                'codigo': cod_gen,
                'componentes': [f"Alérgeno Posición {i+1:02d}"],
                'valor_raw': val,
                'resultado': f"{val} IU/mL",
                'nivel': calcular_nivel_alergia(val)
            })

    return resultados, fecha_muestra, perfil_final


def extraer_desde_archivo(file_storage, dict_alergenos, perfiles_dict, perfil_manual):
    ruta_img = os.path.join(app.config['UPLOAD_FOLDER'], f"{datetime.now().timestamp()}_{file_storage.filename}")
    file_storage.save(ruta_img)
    try:
        img = Image.open(ruta_img)
        img = ImageOps.exif_transpose(img)
        img_gray = img.convert('L')
        img_contrast = ImageEnhance.Contrast(img_gray).enhance(2.5)
        texto_ocr = pytesseract.image_to_string(img_contrast, config=r'--oem 3 --psm 6')
        return procesar_texto_ocr(texto_ocr, dict_alergenos, perfiles_dict, perfil_manual)
    finally:
        if os.path.exists(ruta_img):
            os.remove(ruta_img)


def obtener_ruta_logo():
    for r in [os.path.join(RUTA_DOCS, 'logo.png'), os.path.join(APP_DIR, 'logo.png')]:
        if os.path.exists(r):
            return r
    return None


def dibujar_encabezado_tabla(pdf):
    pdf.set_font("Arial", 'B', 8)
    pdf.cell(85, 7, txt=limpiar_texto_pdf("Alérgeno / Componente"), border='B', align='L')
    pdf.cell(35, 7, txt=limpiar_texto_pdf("Resultado"), border='B', align='C')
    pdf.cell(70, 7, txt=limpiar_texto_pdf("Nivel de Alergia (Clase)"), border='B', align='C', ln=True)


def generar_pdf_y_datos(meta, guardar_json=True):
    """
    Genera el PDF omitiendo campos vacíos de laboratorio, agrupando mezclas en una sola celda,
    y registrando trazabilidad de validación o modificación.
    """
    fecha_file = meta.get('fecha_archivo') or datetime.now().strftime("%Y-%m-%d")
    nombres_cl = re.sub(r'[\\/:*?"<>|_]', '', meta['nombres'].strip().replace(' ', '-')) or 'Paciente'
    apellidos_cl = re.sub(r'[\\/:*?"<>|_]', '', meta['apellidos'].strip().replace(' ', '-')) or 'SN'
    rut_cl = re.sub(r'[^A-Za-z0-9]', '', meta['rut']) or 'SINDOC'
    orden_cl = re.sub(r'[^A-Za-z0-9\-]', '', str(meta['num_examen']).strip()) or 'SN'

    nombre_archivo = f"{fecha_file}__{nombres_cl}__{apellidos_cl}__{rut_cl}__{orden_cl}.pdf"
    ruta_pdf = os.path.join(app.config['REPORTS_FOLDER'], nombre_archivo)

    lab = cargar_laboratorio()
    ruta_logo = obtener_ruta_logo()

    pdf = FPDF()
    pdf.set_auto_page_break(auto=False)
    pdf.add_page()

    # Construcción dinámica de líneas del laboratorio (solo las que tengan contenido)
    lineas_lab = []
    if lab['nombre']:
        lineas_lab.append(('B', 14, 6.0, lab['nombre'].upper()))
    if lab['eslogan']:
        lineas_lab.append(('I', 9, 4.5, lab['eslogan']))
    if lab['direccion']:
        lineas_lab.append(('', 8.5, 4.5, lab['direccion']))
    if lab['contacto']:
        txt_contacto = lab['contacto'] if lab['contacto'].lower().startswith(('tel', 'cont', 'fono', '+')) else f"Contacto: {lab['contacto']}"
        lineas_lab.append(('', 8.5, 4.5, txt_contacto))

    if ruta_logo:
        try:
            with Image.open(ruta_logo) as im_logo:
                w_px, h_px = im_logo.size
                h_logo_mm = min(22.0, 20.0 * (h_px / max(w_px, 1)))
        except Exception:
            h_logo_mm = 18.0

        pdf.image(ruta_logo, x=10, y=8, w=20)
        y_cursor = 9.0
        for estilo, tam, alto, texto in lineas_lab:
            pdf.set_xy(34, y_cursor)
            pdf.set_font("Arial", estilo, tam)
            pdf.cell(166, alto, txt=limpiar_texto_pdf(texto), ln=True, align='L')
            y_cursor = pdf.get_y()

        pdf.set_y(max(y_cursor, 8.0 + h_logo_mm) + 2.5)
        pdf.line(10, pdf.get_y(), 200, pdf.get_y())
        pdf.ln(4)
    elif lineas_lab:
        pdf.set_y(10)
        for estilo, tam, alto, texto in lineas_lab:
            pdf.set_font("Arial", estilo, tam)
            pdf.cell(190, alto, txt=limpiar_texto_pdf(texto), ln=True, align='C')
        pdf.ln(2)
        pdf.line(10, pdf.get_y(), 200, pdf.get_y())
        pdf.ln(4)
    else:
        pdf.set_y(12)

    # Título del Informe
    pdf.set_font("Arial", 'B', 13)
    pdf.cell(190, 7, txt=limpiar_texto_pdf("INFORME DE PANEL DE ALERGIAS (iSIA IFI-100)"), ln=True, align='C')
    pdf.ln(2)

    # Datos del Paciente
    nombre_completo = f"{meta['nombres']} {meta['apellidos']}".strip()
    etiqueta_doc = "Pasaporte" if meta.get('tipo_doc') == "PASAPORTE" else "RUT"
    edad_str = f"{meta['edad']} años" if str(meta.get('edad', '')).strip() else "S/I"
    orden_str = str(meta.get('num_examen', '')).strip() or "S/N"
    perfil_str = str(meta.get('perfil_nombre', '')).strip() or "Estándar"
    perfil_disp = perfil_str[:52] + '...' if len(perfil_str) > 55 else perfil_str

    pdf.set_font("Arial", 'B', 9)
    pdf.cell(95, 5, txt=limpiar_texto_pdf(f"Paciente: {nombre_completo}"), border=0)
    pdf.cell(95, 5, txt=limpiar_texto_pdf(f"{etiqueta_doc}: {meta['rut']}"), border=0, ln=True)
    pdf.cell(95, 5, txt=limpiar_texto_pdf(f"Edad: {edad_str}"), border=0)
    pdf.cell(95, 5, txt=limpiar_texto_pdf(f"Nº Examen / Orden: {orden_str}"), border=0, ln=True)
    pdf.cell(95, 5, txt=limpiar_texto_pdf(f"Fecha / Hora Análisis: {meta['fecha_muestra']}"), border=0)
    pdf.cell(95, 5, txt=limpiar_texto_pdf(f"Perfil iSIA: {perfil_disp}"), border=0, ln=True)

    pdf.ln(2)
    pdf.line(10, pdf.get_y(), 200, pdf.get_y())
    pdf.ln(4)

    dibujar_encabezado_tabla(pdf)

    # Renderizado de filas (individuales y mezclas en celda única)
    for res in meta['resultados']:
        componentes = res.get('componentes') or [res.get('nombre', '')]
        clase = int(re.search(r'^(\d)', res['nivel']).group(1)) if re.search(r'^(\d)', res['nivel']) else 0
        asteriscos = '*' * clase if clase > 0 else ''
        resultado_txt = f"{res['resultado']} {asteriscos}".strip()

        if len(componentes) <= 1:
            h_fila = 6.0
            if pdf.get_y() + h_fila > 274:
                pdf.add_page()
                pdf.set_y(12)
                dibujar_encabezado_tabla(pdf)

            comp_unico = componentes[0] if componentes else ""
            nombre_disp = comp_unico[:48] + '...' if len(comp_unico) > 50 else comp_unico
            pdf.set_font("Arial", '', 7)
            pdf.cell(85, h_fila, txt=limpiar_texto_pdf(f"[{res['codigo']}] {nombre_disp}"), border='B')
            pdf.cell(35, h_fila, txt=limpiar_texto_pdf(resultado_txt), border='B', align='C')
            pdf.cell(70, h_fila, txt=limpiar_texto_pdf(res['nivel']), border='B', align='C', ln=True)
        else:
            # Mezcla de alérgenos: listados verticalmente dentro de la misma celda con un único resultado
            h_linea = 4.2
            h_fila = len(componentes) * h_linea + 1.8
            if pdf.get_y() + h_fila > 274:
                pdf.add_page()
                pdf.set_y(12)
                dibujar_encabezado_tabla(pdf)

            y0 = pdf.get_y()
            y_centro = y0 + (h_fila - 4.5) / 2.0

            # Código de la mezcla a la izquierda de la celda
            pdf.set_font("Arial", 'B', 7)
            pdf.set_xy(10, y_centro)
            pdf.cell(18, 4.5, txt=limpiar_texto_pdf(f"[{res['codigo']}]"), border=0, align='L')

            # Lista ordenada de los componentes dentro de la misma celda
            pdf.set_font("Arial", '', 7)
            for idx, comp in enumerate(componentes):
                comp_disp = comp[:42] + '...' if len(comp) > 44 else comp
                pdf.set_xy(28, y0 + 0.9 + idx * h_linea)
                pdf.cell(67, h_linea, txt=limpiar_texto_pdf(f"- {comp_disp}"), border=0, align='L')

            # Único resultado y clase centrados verticalmente respecto a la totalidad de la mezcla
            pdf.set_xy(95, y_centro)
            pdf.cell(35, 4.5, txt=limpiar_texto_pdf(resultado_txt), border=0, align='C')

            pdf.set_xy(130, y_centro)
            pdf.cell(70, 4.5, txt=limpiar_texto_pdf(res['nivel']), border=0, align='C')

            # Borde inferior unificado de la fila
            pdf.line(10, y0 + h_fila, 200, y0 + h_fila)
            pdf.set_xy(10, y0 + h_fila)

    # Bloque de Firma y Trazabilidad de Modificaciones
    version = int(meta.get('version', 1))
    espacio_requerido = 36 if version > 1 else 24
    if pdf.get_y() + espacio_requerido > 280:
        pdf.add_page()
        pdf.set_y(20)

    pdf.ln(10)
    y_firma = pdf.get_y()
    pdf.line(65, y_firma, 145, y_firma)
    pdf.ln(2)

    profesional_firma = meta.get('modificado_por') if version > 1 and meta.get('modificado_por') else meta.get('creado_por', 'No especificado')
    pdf.set_font("Arial", 'B', 9)
    pdf.cell(190, 5, txt=limpiar_texto_pdf(f"Validado por: TM. {profesional_firma}"), ln=True, align='C')
    pdf.set_font("Arial", 'I', 8)
    pdf.cell(190, 4, txt=limpiar_texto_pdf("Tecnólogo Médico - Firma / Timbre"), ln=True, align='C')

    if version > 1:
        pdf.ln(3)
        pdf.set_fill_color(245, 247, 250)
        pdf.set_font("Arial", 'B', 7.5)
        mod_por = meta.get('modificado_por', profesional_firma)
        mod_fecha = meta.get('fecha_modificacion', '')
        creado_orig = meta.get('creado_por', '')
        linea_audit = f"INFORME MODIFICADO (Versión {version}) | Cambios realizados por: TM. {mod_por} ({mod_fecha})"
        if creado_orig and creado_orig != mod_por:
            linea_audit += f" | Validación original: TM. {creado_orig}"
        pdf.cell(190, 5, txt=limpiar_texto_pdf(linea_audit), border=1, ln=True, align='C', fill=True)

        ultimo_motivo = ""
        if meta.get('historial_modificaciones'):
            ultimo_motivo = meta['historial_modificaciones'][-1].get('motivo', '')
        if ultimo_motivo:
            pdf.set_font("Arial", 'I', 7)
            pdf.cell(190, 4.5, txt=limpiar_texto_pdf(f"Nota de modificación: {ultimo_motivo}"), border=0, ln=True, align='C')

    pdf.output(ruta_pdf)

    meta['archivo_pdf'] = nombre_archivo
    meta['fecha_archivo'] = fecha_file
    if guardar_json:
        ruta_json = os.path.join(app.config['DATOS_FOLDER'], nombre_archivo[:-4] + '.json')
        with open(ruta_json, 'w', encoding='utf-8') as f:
            json.dump(meta, f, ensure_ascii=False, indent=4)

    return nombre_archivo


# ==================== INTERFAZ WEB COMPLETA ====================

HTML_PAGE = r"""
<!DOCTYPE html>
<html lang="es">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Sistema iSIA IFI-100</title>
    <style>
        body { font-family: 'Segoe UI', Arial, sans-serif; background: #eef2f5; margin: 0; padding: 15px; color: #1e293b; }
        .box { background: white; max-width: 920px; margin: auto; padding: 22px; border-radius: 10px; box-shadow: 0 4px 15px rgba(0,0,0,0.08); position: relative; }

        .top-bar { display: flex; justify-content: space-between; align-items: flex-start; flex-wrap: wrap; gap: 10px; margin-bottom: 15px; }
        .header-top { display: flex; align-items: center; }
        .logo-img { height: 60px; margin-right: 14px; border-radius: 5px; }
        .header-text h2 { color: #2c3e50; margin: 0; font-size: 21px; }
        .header-text h4 { color: #555; margin: 3px 0 0 0; font-weight: 600; font-size: 14px; }
        .header-text p { color: #777; margin: 2px 0 0 0; font-size: 12px; }

        .right-controls { display: flex; flex-direction: column; align-items: flex-end; gap: 6px; }
        .status-container { display: flex; align-items: center; font-weight: bold; font-size: 12px; }
        .dot { height: 10px; width: 10px; background-color: #dc3545; border-radius: 50%; display: inline-block; margin-right: 6px; }
        .user-bar { display: flex; align-items: center; gap: 6px; background: #f0f7ff; border: 1px solid #cce3ff; padding: 5px 10px; border-radius: 6px; font-size: 12.5px; }
        .btn-mini { width: auto; margin: 0; padding: 4px 9px; font-size: 11.5px; border-radius: 4px; background: #475569; color: white; border: none; cursor: pointer; font-weight: 600; }
        .btn-mini:hover { background: #334155; }
        .btn-mini-danger { background: #dc3545; }
        .btn-mini-danger:hover { background: #bb2d3b; }

        .tabs { display: flex; margin-bottom: 18px; border-bottom: 2px solid #ddd; flex-wrap: wrap; }
        .tab { flex: 1; padding: 11px 8px; text-align: center; cursor: pointer; font-weight: bold; background: #f8f9fa; border-right: 1px solid #ddd; font-size: 13.5px; min-width: 120px; }
        .tab:last-child { border-right: none; }
        .tab.active { background: #007bff; color: white; }

        .grid { display: grid; grid-template-columns: repeat(3, 1fr); gap: 10px; margin-bottom: 15px; }
        .grid-2 { display: grid; grid-template-columns: 1fr 1fr; gap: 15px; margin-bottom: 15px; }
        @media (max-width: 720px) { .grid, .grid-2 { grid-template-columns: 1fr; } }

        .doc-group { display: flex; gap: 5px; }
        .doc-group select { width: 42%; font-size: 12px; padding: 6px; }
        .doc-group input { width: 58%; }

        .barcode-group { display: flex; gap: 4px; align-items: center; }
        .barcode-group input { flex: 1; transition: background-color 0.25s, border-color 0.25s; }
        .barcode-ok { background-color: #e8f5e9 !important; border-color: #28a745 !important; }
        .btn-icon { width: auto; margin: 0; padding: 7px 9px; font-size: 13px; background: #0d6efd; border-radius: 5px; }
        .btn-icon:hover { background: #0b5ed7; }

        .panel-card { background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 8px; padding: 12px; margin-bottom: 12px; }
        .panel-card-opt { background: #f4f8f6; border: 1px dashed #94b8a3; border-radius: 8px; padding: 12px; margin-bottom: 12px; }
        .panel-title { font-weight: bold; color: #1e293b; margin-bottom: 8px; font-size: 14px; display: block; }
        .sub-header-panel { background: #e2e8f0; color: #1e293b; font-weight: bold; padding: 6px 10px; border-radius: 4px; margin: 10px 0 6px 0; font-size: 13px; }

        label { font-size: 12.5px; font-weight: 600; display: block; margin-bottom: 3px; }
        input, select { width: 100%; padding: 8px; border: 1px solid #ccc; border-radius: 5px; box-sizing: border-box; font-size: 13.5px; }
        button { width: 100%; padding: 10px; background: #28a745; color: white; border: none; border-radius: 5px; font-weight: bold; font-size: 15px; cursor: pointer; margin-top: 10px; }
        button:hover { background: #218838; }
        .btn-secundario { background: #6c757d; width: auto; margin-bottom: 12px; padding: 8px 14px; font-size: 13px; }
        .btn-secundario:hover { background: #5a6268; }

        .item-manual { display: flex; align-items: center; justify-content: space-between; margin-bottom: 6px; background: #f9f9f9; padding: 7px 10px; border-radius: 4px; border: 1px solid #eee; }
        .item-manual .item-info { flex: 2; font-size: 13px; padding-right: 10px; }
        .item-manual input { flex: 1; max-width: 120px; }
        .lista-mezcla { margin: 3px 0 0 0; padding-left: 18px; font-size: 12px; color: #334155; }
        .lista-mezcla li { margin-bottom: 1px; }

        #mensaje { margin-top: 15px; text-align: center; font-weight: bold; }
        .alerta-discordancia { background: #fff3cd; border: 1px solid #ffeeba; color: #856404; padding: 12px; border-radius: 6px; margin-top: 10px; text-align: left; font-size: 13px; font-weight: normal; }
        .alerta-discordancia ul { margin: 6px 0 0 0; padding-left: 20px; }
        .info-lis { background: #e8f4fd; border: 1px solid #b6d4fe; color: #084298; padding: 12px; border-radius: 6px; margin-bottom: 15px; font-size: 13px; }
        .trama-box { background: #1e293b; color: #e2e8f0; padding: 10px; border-radius: 6px; font-family: monospace; font-size: 12px; white-space: pre-wrap; margin-bottom: 10px; max-height: 150px; overflow-y: auto; }

        table { width: 100%; border-collapse: collapse; margin-top: 10px; }
        th, td { padding: 9px; text-align: left; border-bottom: 1px solid #ddd; font-size: 12.5px; }
        th { background-color: #f1f1f1; color: #333; }
        .acciones-cell { display: flex; gap: 5px; flex-wrap: wrap; }
        .btn-ver { background: #17a2b8; color: white; padding: 5px 10px; text-decoration: none; border-radius: 4px; font-size: 11.5px; font-weight: bold; display: inline-block; border: none; cursor: pointer; margin: 0; width: auto; }
        .btn-editar { background: #f59e0b; color: white; padding: 5px 10px; border-radius: 4px; font-size: 11.5px; font-weight: bold; border: none; cursor: pointer; margin: 0; width: auto; }
        .btn-editar:hover { background: #d97706; }
        .btn-respaldo { background: #64748b; color: white; padding: 5px 9px; border-radius: 4px; font-size: 11.5px; font-weight: bold; border: none; cursor: pointer; margin: 0; width: auto; }
        .badge-ver { background: #fef3c7; color: #92400e; border: 1px solid #fde68a; font-size: 11px; padding: 2px 6px; border-radius: 4px; display: inline-block; margin-top: 3px; }

        /* Modales */
        .modal-overlay { position: fixed; inset: 0; background: rgba(15, 23, 42, 0.65); display: none; align-items: center; justify-content: center; z-index: 1000; padding: 15px; }
        .modal-card { background: white; width: 100%; max-width: 440px; border-radius: 10px; padding: 22px; box-shadow: 0 10px 30px rgba(0,0,0,0.25); max-height: 90vh; overflow-y: auto; }
        .modal-card h3 { margin-top: 0; color: #1e293b; }
        .link-accion { color: #007bff; cursor: pointer; font-size: 13px; text-decoration: underline; display: inline-block; margin-top: 10px; }
    </style>
</head>
<body>
    <!-- MODAL DE INICIO DE SESIÓN OBLIGATORIO -->
    <div id="modal-auth" class="modal-overlay" style="display:flex;">
        <div class="modal-card">
            <div id="vista-login">
                <h3>🔐 Acceso de Profesional</h3>
                <p style="font-size: 13px; color: #555;">Seleccione su usuario e ingrese su contraseña para registrar o modificar informes.</p>
                <div style="margin-bottom: 12px;">
                    <label>Tecnólogo Médico:</label>
                    <select id="login_usuario" onchange="verificarEstadoClaveLogin()"></select>
                </div>
                <div id="bloque-crear-clave" style="display:none; background:#fff8e1; border:1px solid #ffe082; padding:10px; border-radius:6px; margin-bottom:10px; font-size:12.5px; color:#6d4c41;">
                    Este usuario aún no tiene contraseña asignada. Escriba una nueva contraseña abajo para proteger su cuenta.
                </div>
                <div style="margin-bottom: 12px;">
                    <label id="lbl-login-pass">Contraseña:</label>
                    <input type="password" id="login_password" placeholder="Ingrese su contraseña" onkeydown="if(event.key==='Enter') hacerLogin()">
                </div>
                <button onclick="hacerLogin()">Iniciar Sesión</button>
                <div style="text-align: center;">
                    <span class="link-accion" onclick="mostrarRegistro(true)">➕ Registrar nuevo Tecnólogo Médico</span>
                </div>
            </div>

            <div id="vista-registro" style="display:none;">
                <h3>➕ Nuevo Profesional</h3>
                <div style="margin-bottom: 10px;">
                    <label>Nombre y Apellido Completo:</label>
                    <input type="text" id="reg_nombre" placeholder="Ej: María Soto Rojas">
                </div>
                <div style="margin-bottom: 10px;">
                    <label>Contraseña Personal:</label>
                    <input type="password" id="reg_pass1" placeholder="Mínimo 4 caracteres">
                </div>
                <div style="margin-bottom: 12px;">
                    <label>Confirmar Contraseña:</label>
                    <input type="password" id="reg_pass2" placeholder="Repita su contraseña">
                </div>
                <button onclick="registrarUsuario()">Registrar e Ingresar</button>
                <div style="text-align: center;">
                    <span class="link-accion" onclick="mostrarRegistro(false)">← Volver a Iniciar Sesión</span>
                </div>
            </div>
        </div>
    </div>

    <!-- MODAL DATOS DEL LABORATORIO (laboratorio.json) -->
    <div id="modal-lab" class="modal-overlay">
        <div class="modal-card">
            <h3>⚙️ Datos del Laboratorio</h3>
            <p style="font-size:12.5px; color:#555;">Se guardan en <code>laboratorio.json</code>. Los campos que deje vacíos se omitirán automáticamente del informe PDF.</p>
            <div style="margin-bottom:10px;"><label>Nombre del Laboratorio:</label><input type="text" id="lab_nombre" placeholder="Ej: LabWork (o vacío para omitir)"></div>
            <div style="margin-bottom:10px;"><label>Eslogan / Especialidad:</label><input type="text" id="lab_eslogan" placeholder="Ej: Laboratorio Clínico & Biología Molecular"></div>
            <div style="margin-bottom:10px;"><label>Dirección:</label><input type="text" id="lab_direccion" placeholder="Ej: Av. Providencia 1234, Santiago"></div>
            <div style="margin-bottom:12px;"><label>Número de Contacto / Teléfono:</label><input type="text" id="lab_contacto" placeholder="Ej: +56 2 2345 6789"></div>
            <button onclick="guardarDatosLab()">💾 Guardar Configuración</button>
            <button class="btn-secundario" style="width:100%; margin-top:8px;" onclick="cerrarModal('modal-lab')">Cancelar</button>
        </div>
    </div>

    <!-- MODAL CAMBIAR CONTRASEÑA -->
    <div id="modal-clave" class="modal-overlay">
        <div class="modal-card">
            <h3>🔑 Cambiar mi Contraseña</h3>
            <div style="margin-bottom:10px;"><label>Contraseña Actual:</label><input type="password" id="clave_actual"></div>
            <div style="margin-bottom:10px;"><label>Nueva Contraseña:</label><input type="password" id="clave_nueva1"></div>
            <div style="margin-bottom:12px;"><label>Repetir Nueva Contraseña:</label><input type="password" id="clave_nueva2"></div>
            <button onclick="cambiarMiClave()">Actualizar Contraseña</button>
            <button class="btn-secundario" style="width:100%; margin-top:8px;" onclick="cerrarModal('modal-clave')">Cancelar</button>
        </div>
    </div>

    <!-- MODAL ESCÁNER DE CÓDIGO DE BARRAS POR CÁMARA -->
    <div id="modal-barcode" class="modal-overlay">
        <div class="modal-card" style="max-width: 500px;">
            <h3>📷 Escanear Código de Barras</h3>
            <p style="font-size:12.5px; color:#555;">Apunte al código de barras de la muestra o tome una captura si su navegador móvil restringe video en red local.</p>
            <video id="barcode-video" style="width:100%; border-radius:8px; background:#000; display:none;" autoplay playsinline muted></video>
            <div id="barcode-fallback" style="margin-top:10px;">
                <label>Capturar foto del código de barras:</label>
                <input type="file" id="barcode-file" accept="image/*" capture="environment" onchange="escanearDesdeFoto(this)">
            </div>
            <div id="barcode-status" style="margin-top:10px; font-size:13px; color:#0d6efd; font-weight:bold; text-align:center;"></div>
            <button class="btn-secundario" style="width:100%; margin-top:12px;" onclick="cerrarEscanerCamara()">Cerrar Escáner</button>
        </div>
    </div>

    <!-- MODAL HISTORIAL DE RESPALDOS -->
    <div id="modal-respaldos" class="modal-overlay">
        <div class="modal-card" style="max-width: 560px;">
            <h3>🕘 Versiones Anteriores y Auditoría</h3>
            <div id="contenido-respaldos" style="font-size:13px;"></div>
            <button class="btn-secundario" style="width:100%; margin-top:12px;" onclick="cerrarModal('modal-respaldos')">Cerrar</button>
        </div>
    </div>

    <div class="box">
        <div class="top-bar">
            <div class="header-top">
                <img src="/logo.png" alt="Logo" class="logo-img" onerror="this.style.display='none'">
                <div class="header-text">
                    <h2>Sistema iSIA IFI-100</h2>
                    <h4 id="ui-lab-nombre" style="{{ '' if lab_info.nombre else 'display:none;' }}">{{ lab_info.nombre }}</h4>
                    <p id="ui-lab-extra" style="{{ '' if (lab_info.eslogan or lab_info.contacto) else 'display:none;' }}">
                        {{ lab_info.eslogan }}{% if lab_info.eslogan and lab_info.contacto %} • {% endif %}{{ lab_info.contacto }}
                    </p>
                </div>
            </div>

            <div class="right-controls">
                <div class="status-container">
                    <span class="dot" id="status-dot"></span>
                    <span id="status-text">Conectando...</span>
                </div>
                <div class="user-bar">
                    <span>👤 <b id="nombre-usuario-activo">Sin sesión</b></span>
                    <button class="btn-mini" onclick="abrirModalLab()" title="Datos del Laboratorio">⚙️ Datos Lab</button>
                    <button class="btn-mini" onclick="abrirModalClave()" title="Cambiar contraseña">🔑</button>
                    <button class="btn-mini btn-mini-danger" onclick="cerrarSesion()">Salir</button>
                </div>
            </div>
        </div>

        <div class="tabs">
            <div class="tab active" onclick="switchTab('ocr')">📷 Desde Foto</div>
            <div class="tab" onclick="switchTab('manual')">✍️ Ingreso Manual</div>
            <div class="tab" onclick="switchTab('equipo')">📡 Equipo (LIS)</div>
            <div class="tab" onclick="switchTab('historial')">📂 Buscar / Modificar</div>
        </div>

        <!-- PANEL DE DATOS DEL PACIENTE (Creación) -->
        <div id="panel-ingreso">
            <div class="grid">
                <div><label>Nombres:</label><input type="text" id="nombres"></div>
                <div><label>Apellidos:</label><input type="text" id="apellidos"></div>
                <div>
                    <label>Identificación:</label>
                    <div class="doc-group">
                        <select id="tipo_doc" onchange="cambiarTipoDoc('tipo_doc', 'rut')">
                            <option value="RUT">RUT</option>
                            <option value="PASAPORTE">Pasaporte</option>
                        </select>
                        <input type="text" id="rut" placeholder="12.345.678-K" oninput="formatearDocumento(this, 'tipo_doc')" maxlength="12">
                    </div>
                </div>
                <div><label>Edad:</label><input type="number" id="edad" placeholder="Años"></div>
                <div>
                    <label>Nº Orden / Muestra <small style="color:#0d6efd;">(F2 = Lector)</small>:</label>
                    <div class="barcode-group">
                        <input type="text" id="num_examen" placeholder="Escanee o escriba..." onkeydown="capturarPistolaBarcode(event, this)">
                        <button type="button" class="btn-icon" title="Enfocar para pistola lectora USB (F2)" onclick="enfocarInputOrden('num_examen')">🔫</button>
                        <button type="button" class="btn-icon" title="Escanear con cámara" onclick="abrirEscanerCamara('num_examen')">📷</button>
                    </div>
                </div>
                <div><label>Fecha Muestra (Opcional):</label><input type="datetime-local" id="fecha_manual"></div>
            </div>
            <hr style="margin: 18px 0; border: 0; border-top: 1px solid #eee;">
        </div>

        <!-- PESTAÑA 1: OCR -->
        <div id="sec-ocr">
            <div class="grid-2">
                <div class="panel-card">
                    <span class="panel-title">1. Boleta / Panel Principal (Obligatorio)</span>
                    <label>Perfil del Test 1:</label>
                    <select id="select_perfil_ocr_1" style="margin-bottom: 10px;">
                        <option value="">-- Detección Automática por Foto --</option>
                        {% for key, perf in perfiles.items() %}
                            <option value="{{ key }}">{{ key }} - {{ perf.nombre }}</option>
                        {% endfor %}
                    </select>
                    <label>Imagen Boleta 1:</label>
                    <input type="file" id="foto_boleta_1" accept="image/*" capture="environment">
                </div>

                <div class="panel-card-opt">
                    <span class="panel-title">2. Segundo Panel (Opcional - Consolidar)</span>
                    <label>Perfil del Test 2:</label>
                    <select id="select_perfil_ocr_2" style="margin-bottom: 10px;">
                        <option value="">-- Detección Automática por Foto --</option>
                        {% for key, perf in perfiles.items() %}
                            <option value="{{ key }}">{{ key }} - {{ perf.nombre }}</option>
                        {% endfor %}
                    </select>
                    <label>Imagen Boleta 2:</label>
                    <input type="file" id="foto_boleta_2" accept="image/*" capture="environment">
                </div>
            </div>
            <button onclick="enviarOCR()">Generar Informe con OCR</button>
        </div>

        <!-- PESTAÑA 2: MANUAL -->
        <div id="sec-manual" style="display:none;">
            <div class="grid-2">
                <div>
                    <label>1. Perfil Principal (Obligatorio):</label>
                    <select id="select_perfil_1" onchange="cargarFormularioPerfil(1)">
                        <option value="">-- Seleccione Perfil 1 --</option>
                        {% for key, perf in perfiles.items() %}
                            <option value="{{ key }}">{{ key }} - {{ perf.nombre }}</option>
                        {% endfor %}
                    </select>
                </div>
                <div>
                    <label>2. Segundo Perfil (Opcional - Consolidar):</label>
                    <select id="select_perfil_2" onchange="cargarFormularioPerfil(2)">
                        <option value="">-- Ninguno (Solo 1 Panel) --</option>
                        {% for key, perf in perfiles.items() %}
                            <option value="{{ key }}">{{ key }} - {{ perf.nombre }}</option>
                        {% endfor %}
                    </select>
                </div>
            </div>

            <div style="margin-top: 10px; max-height: 340px; overflow-y: auto; padding-right: 4px;">
                <div id="contenedor_alergenos_1"></div>
                <div id="contenedor_alergenos_2"></div>
            </div>
            <button onclick="enviarManual()">Generar Informe Manual</button>
        </div>

        <!-- PESTAÑA 3: EQUIPO LIS -->
        <div id="sec-equipo" style="display:none;">
            <div class="info-lis">
                <b>Configuración de Red en el Analizador iSIA IFI-100:</b><br>
                IP del Servidor: <b>{{ ip_local }}</b> &nbsp;|&nbsp; Puerto TCP (LIS): <b>{{ puerto_equipo }}</b>
            </div>
            <button onclick="cargarTransmisiones()" class="btn-secundario">🔄 Actualizar Bandeja del Equipo</button>
            <div id="lista-transmisiones" style="max-height: 380px; overflow-y: auto;"></div>
        </div>

        <!-- PESTAÑA 4: HISTORIAL Y MODIFICACIÓN -->
        <div id="sec-historial" style="display:none;">
            <div style="display:flex; gap:8px; flex-wrap:wrap; margin-bottom:10px;">
                <button onclick="fetch('/abrir_carpeta?tipo=informes')" class="btn-secundario" style="margin:0;">📂 Abrir Carpeta de Informes</button>
                <button onclick="fetch('/abrir_carpeta?tipo=respaldos')" class="btn-secundario" style="margin:0;">🗄️ Abrir Carpeta de Respaldos</button>
            </div>
            <input type="text" id="buscador" placeholder="🔍 Buscar por nombre, apellido, RUT/Pasaporte, fecha o Nº de orden..." onkeyup="filtrarHistorial()" style="margin-bottom: 10px; font-size: 14px;">
            <div style="max-height: 420px; overflow-y: auto;">
                <table>
                    <thead>
                        <tr>
                            <th>Fecha / Hora</th>
                            <th>Paciente</th>
                            <th>Documento</th>
                            <th>Nº Orden</th>
                            <th>Estado / Profesional</th>
                            <th>Acciones</th>
                        </tr>
                    </thead>
                    <tbody id="tabla-informes"></tbody>
                </table>
            </div>
        </div>

        <!-- SECCIÓN DE EDICIÓN DE INFORME EXISTENTE -->
        <div id="sec-editar" style="display:none;">
            <div style="background:#fffbeb; border:1px solid #fde68a; padding:12px; border-radius:8px; margin-bottom:15px;">
                <b style="color:#92400e;">✏️ Modificando Informe Existente</b>
                <div id="info-edicion-cabecera" style="font-size:12.5px; color:#78350f; margin-top:4px;"></div>
            </div>
            <input type="hidden" id="edit_archivo_original">

            <div class="grid">
                <div><label>Nombres:</label><input type="text" id="edit_nombres"></div>
                <div><label>Apellidos:</label><input type="text" id="edit_apellidos"></div>
                <div>
                    <label>Identificación:</label>
                    <div class="doc-group">
                        <select id="edit_tipo_doc" onchange="cambiarTipoDoc('edit_tipo_doc', 'edit_rut')">
                            <option value="RUT">RUT</option>
                            <option value="PASAPORTE">Pasaporte</option>
                        </select>
                        <input type="text" id="edit_rut" oninput="formatearDocumento(this, 'edit_tipo_doc')">
                    </div>
                </div>
                <div><label>Edad:</label><input type="number" id="edit_edad"></div>
                <div>
                    <label>Nº Orden / Muestra:</label>
                    <div class="barcode-group">
                        <input type="text" id="edit_num_examen" onkeydown="capturarPistolaBarcode(event, this)">
                        <button type="button" class="btn-icon" onclick="enfocarInputOrden('edit_num_examen')">🔫</button>
                        <button type="button" class="btn-icon" onclick="abrirEscanerCamara('edit_num_examen')">📷</button>
                    </div>
                </div>
                <div><label>Fecha / Hora Análisis:</label><input type="text" id="edit_fecha_muestra"></div>
            </div>

            <div class="grid-2">
                <div><label>Nombre del Perfil en Informe:</label><input type="text" id="edit_perfil_nombre"></div>
                <div><label>Motivo de la Modificación (Registro de auditoría):</label><input type="text" id="edit_motivo" placeholder="Ej: Corrección de resultado / datos del paciente"></div>
            </div>

            <div id="bloque-cargar-perfil-legacy" style="display:none; background:#eef2ff; padding:10px; border-radius:6px; margin-bottom:10px;">
                <label>Este informe fue creado con una versión anterior sin respaldo de campos. Seleccione un perfil para cargar sus alérgenos:</label>
                <select id="edit_perfil_legacy" onchange="cargarAlergenosLegacyEnEditor()">
                    <option value="">-- Seleccionar Perfil --</option>
                    {% for key, perf in perfiles.items() %}
                        <option value="{{ key }}">{{ key }} - {{ perf.nombre }}</option>
                    {% endfor %}
                </select>
            </div>

            <label>Resultados del Informe:</label>
            <div id="contenedor_edit_resultados" style="max-height: 300px; overflow-y: auto; margin-bottom: 12px; border:1px solid #e2e8f0; border-radius:6px; padding:8px;"></div>

            <div style="display:flex; gap:10px;">
                <button onclick="guardarModificacionInforme()" style="background:#d97706;">💾 Guardar Cambios y Respaldar Versión Anterior</button>
                <button onclick="switchTab('historial')" class="btn-secundario" style="margin-top:10px; width:auto; padding:10px 22px;">Cancelar</button>
            </div>
        </div>

        <div id="mensaje"></div>
    </div>

    <script>
        const alergenosDict = {{ alergenos | tojson }};
        const perfilesDict = {{ perfiles | tojson }};
        let informesDisponibles = [];
        let usuariosLista = [];
        let usuarioActual = null;
        let streamCamara = null;
        let intervaloBarcode = null;
        let inputDestinoBarcode = 'num_examen';

        // Atajo F2 para enfocar rápidamente el lector de código de barras
        document.addEventListener('keydown', (e) => {
            if (e.key === 'F2') {
                e.preventDefault();
                const editVisible = document.getElementById('sec-editar').style.display === 'block';
                enfocarInputOrden(editVisible ? 'edit_num_examen' : 'num_examen');
            }
        });

        // Verificar sesión al iniciar
        verificarSesion();

        setInterval(() => {
            fetch('/ping')
                .then(r => {
                    const dot = document.getElementById('status-dot');
                    const txt = document.getElementById('status-text');
                    if (r.ok) { dot.style.backgroundColor = '#28a745'; txt.innerText = 'Servidor Activo'; }
                    else { dot.style.backgroundColor = '#dc3545'; txt.innerText = 'Error Local'; }
                })
                .catch(() => {
                    document.getElementById('status-dot').style.backgroundColor = '#dc3545';
                    document.getElementById('status-text').innerText = 'Desconectado';
                });
        }, 3000);

        // ==================== AUTENTICACIÓN DE USUARIOS ====================
        function verificarSesion() {
            fetch('/api/auth/estado')
                .then(r => r.json())
                .then(d => {
                    usuariosLista = d.usuarios || [];
                    poblarSelectUsuarios();
                    if (d.autenticado && d.usuario) {
                        usuarioActual = d.usuario;
                        document.getElementById('nombre-usuario-activo').innerText = `TM. ${usuarioActual}`;
                        document.getElementById('modal-auth').style.display = 'none';
                    } else {
                        usuarioActual = null;
                        document.getElementById('nombre-usuario-activo').innerText = 'Sin sesión';
                        document.getElementById('modal-auth').style.display = 'flex';
                        if (usuariosLista.length === 0) mostrarRegistro(true);
                    }
                });
        }

        function poblarSelectUsuarios() {
            const sel = document.getElementById('login_usuario');
            sel.innerHTML = '<option value="">-- Seleccione su Nombre --</option>';
            usuariosLista.forEach(u => {
                sel.innerHTML += `<option value="${u.nombre}">${u.nombre}</option>`;
            });
            verificarEstadoClaveLogin();
        }

        function verificarEstadoClaveLogin() {
            const nom = document.getElementById('login_usuario').value;
            const info = usuariosLista.find(u => u.nombre === nom);
            const bloque = document.getElementById('bloque-crear-clave');
            const lbl = document.getElementById('lbl-login-pass');
            if (info && !info.tiene_clave) {
                bloque.style.display = 'block';
                lbl.innerText = 'Crear Nueva Contraseña:';
            } else {
                bloque.style.display = 'none';
                lbl.innerText = 'Contraseña:';
            }
        }

        function mostrarRegistro(mostrar) {
            document.getElementById('vista-login').style.display = mostrar ? 'none' : 'block';
            document.getElementById('vista-registro').style.display = mostrar ? 'block' : 'none';
        }

        function hacerLogin() {
            const nombre = document.getElementById('login_usuario').value;
            const password = document.getElementById('login_password').value;
            if (!nombre) { alert("Seleccione su usuario"); return; }
            if (!password || password.length < 4) { alert("Ingrese una contraseña de al menos 4 caracteres"); return; }

            fetch('/api/auth/login', {
                method: 'POST',
                headers: {'Content-Type': 'application/json'},
                body: JSON.stringify({ nombre, password })
            })
            .then(r => r.json())
            .then(d => {
                if (d.success) {
                    document.getElementById('login_password').value = '';
                    verificarSesion();
                } else {
                    alert(d.error || "Contraseña incorrecta");
                }
            });
        }

        function registrarUsuario() {
            const nombre = document.getElementById('reg_nombre').value.trim();
            const p1 = document.getElementById('reg_pass1').value;
            const p2 = document.getElementById('reg_pass2').value;
            if (!nombre) { alert("Ingrese su nombre completo"); return; }
            if (p1.length < 4) { alert("La contraseña debe tener al menos 4 caracteres"); return; }
            if (p1 !== p2) { alert("Las contraseñas no coinciden"); return; }

            fetch('/api/auth/registro', {
                method: 'POST',
                headers: {'Content-Type': 'application/json'},
                body: JSON.stringify({ nombre, password: p1 })
            })
            .then(r => r.json())
            .then(d => {
                if (d.success) {
                    document.getElementById('reg_nombre').value = '';
                    document.getElementById('reg_pass1').value = '';
                    document.getElementById('reg_pass2').value = '';
                    mostrarRegistro(false);
                    verificarSesion();
                } else {
                    alert(d.error);
                }
            });
        }

        function cerrarSesion() {
            fetch('/api/auth/logout', { method: 'POST' }).then(() => verificarSesion());
        }

        function abrirModalClave() {
            document.getElementById('clave_actual').value = '';
            document.getElementById('clave_nueva1').value = '';
            document.getElementById('clave_nueva2').value = '';
            document.getElementById('modal-clave').style.display = 'flex';
        }

        function cambiarMiClave() {
            const actual = document.getElementById('clave_actual').value;
            const nueva1 = document.getElementById('clave_nueva1').value;
            const nueva2 = document.getElementById('clave_nueva2').value;
            if (nueva1.length < 4) { alert("La nueva contraseña debe tener al menos 4 caracteres"); return; }
            if (nueva1 !== nueva2) { alert("La confirmación no coincide"); return; }

            fetch('/api/auth/cambiar_clave', {
                method: 'POST',
                headers: {'Content-Type': 'application/json'},
                body: JSON.stringify({ actual, nueva: nueva1 })
            })
            .then(r => r.json())
            .then(d => {
                if (d.success) {
                    alert("Contraseña actualizada correctamente.");
                    cerrarModal('modal-clave');
                } else {
                    alert(d.error);
                }
            });
        }

        // ==================== CONFIGURACIÓN DEL LABORATORIO ====================
        function abrirModalLab() {
            fetch('/api/laboratorio')
                .then(r => r.json())
                .then(d => {
                    document.getElementById('lab_nombre').value = d.nombre || '';
                    document.getElementById('lab_eslogan').value = d.eslogan || '';
                    document.getElementById('lab_direccion').value = d.direccion || '';
                    document.getElementById('lab_contacto').value = d.contacto || '';
                    document.getElementById('modal-lab').style.display = 'flex';
                });
        }

        function guardarDatosLab() {
            const payload = {
                nombre: document.getElementById('lab_nombre').value,
                eslogan: document.getElementById('lab_eslogan').value,
                direccion: document.getElementById('lab_direccion').value,
                contacto: document.getElementById('lab_contacto').value
            };
            fetch('/api/laboratorio', {
                method: 'POST',
                headers: {'Content-Type': 'application/json'},
                body: JSON.stringify(payload)
            })
            .then(r => r.json())
            .then(d => {
                if (d.success) {
                    const h4 = document.getElementById('ui-lab-nombre');
                    const p = document.getElementById('ui-lab-extra');
                    h4.innerText = d.lab.nombre;
                    h4.style.display = d.lab.nombre ? 'block' : 'none';
                    const partes = [d.lab.eslogan, d.lab.contacto].filter(Boolean);
                    p.innerText = partes.join(' • ');
                    p.style.display = partes.length ? 'block' : 'none';
                    cerrarModal('modal-lab');
                } else {
                    alert(d.error);
                }
            });
        }

        function cerrarModal(id) {
            document.getElementById(id).style.display = 'none';
        }

        // ==================== CÓDIGO DE BARRAS (PISTOLA USB Y CÁMARA) ====================
        function sonarBeep() {
            try {
                const ctx = new (window.AudioContext || window.webkitAudioContext)();
                const osc = ctx.createOscillator();
                const gain = ctx.createGain();
                osc.type = 'sine';
                osc.frequency.setValueAtTime(1050, ctx.currentTime);
                gain.gain.setValueAtTime(0.12, ctx.currentTime);
                osc.connect(gain);
                gain.connect(ctx.destination);
                osc.start();
                osc.stop(ctx.currentTime + 0.09);
            } catch (e) {}
        }

        function enfocarInputOrden(idInput) {
            const inp = document.getElementById(idInput);
            inp.focus();
            inp.select();
            inp.classList.add('barcode-ok');
            setTimeout(() => inp.classList.remove('barcode-ok'), 800);
        }

        function capturarPistolaBarcode(event, input) {
            if (event.key === 'Enter') {
                event.preventDefault();
                input.value = input.value.replace(/[\x00-\x1F\x7F]/g, '').trim();
                if (input.value) {
                    sonarBeep();
                    input.classList.add('barcode-ok');
                    setTimeout(() => input.classList.remove('barcode-ok'), 1200);
                }
            }
        }

        async function abrirEscanerCamara(idDestino) {
            inputDestinoBarcode = idDestino;
            const modal = document.getElementById('modal-barcode');
            const video = document.getElementById('barcode-video');
            const status = document.getElementById('barcode-status');
            document.getElementById('barcode-file').value = '';
            status.innerText = 'Iniciando lector...';
            modal.style.display = 'flex';

            if (navigator.mediaDevices && navigator.mediaDevices.getUserMedia && ('BarcodeDetector' in window)) {
                try {
                    streamCamara = await navigator.mediaDevices.getUserMedia({ video: { facingMode: 'environment' } });
                    video.srcObject = streamCamara;
                    video.style.display = 'block';
                    status.innerText = 'Apunte al código de barras...';

                    const detector = new BarcodeDetector({
                        formats: ['code_128', 'code_39', 'ean_13', 'ean_8', 'codabar', 'itf', 'qr_code']
                    });

                    intervaloBarcode = setInterval(async () => {
                        if (video.readyState === video.HAVE_ENOUGH_DATA) {
                            try {
                                const codes = await detector.detect(video);
                                if (codes.length > 0 && codes[0].rawValue) {
                                    asignarCodigoLeido(codes[0].rawValue);
                                }
                            } catch (err) {}
                        }
                    }, 300);
                } catch (err) {
                    video.style.display = 'none';
                    status.innerText = 'Use el botón de arriba para tomar foto al código de barras.';
                }
            } else {
                video.style.display = 'none';
                status.innerText = 'Tome una foto del código de barras para extraer el número.';
            }
        }

        async function escanearDesdeFoto(fileInput) {
            if (!fileInput.files || !fileInput.files[0]) return;
            const status = document.getElementById('barcode-status');
            status.innerText = 'Analizando imagen...';

            if ('BarcodeDetector' in window) {
                try {
                    const bitmap = await createImageBitmap(fileInput.files[0]);
                    const detector = new BarcodeDetector({
                        formats: ['code_128', 'code_39', 'ean_13', 'ean_8', 'codabar', 'itf', 'qr_code']
                    });
                    const codes = await detector.detect(bitmap);
                    if (codes.length > 0 && codes[0].rawValue) {
                        asignarCodigoLeido(codes[0].rawValue);
                        return;
                    }
                } catch (e) {}
            }
            status.innerText = 'No se detectó un código nítido. Intente acercar más la cámara o ingréselo manualmente.';
        }

        function asignarCodigoLeido(valor) {
            const limpio = valor.replace(/[\x00-\x1F\x7F]/g, '').trim();
            const inp = document.getElementById(inputDestinoBarcode);
            inp.value = limpio;
            sonarBeep();
            inp.classList.add('barcode-ok');
            setTimeout(() => inp.classList.remove('barcode-ok'), 1500);
            cerrarEscanerCamara();
        }

        function cerrarEscanerCamara() {
            if (intervaloBarcode) { clearInterval(intervaloBarcode); intervaloBarcode = null; }
            if (streamCamara) { streamCamara.getTracks().forEach(t => t.stop()); streamCamara = null; }
            document.getElementById('barcode-video').style.display = 'none';
            cerrarModal('modal-barcode');
        }

        // ==================== DOCUMENTO RUT / PASAPORTE ====================
        function cambiarTipoDoc(idSelect, idInput) {
            const tipo = document.getElementById(idSelect).value;
            const inp = document.getElementById(idInput);
            inp.value = '';
            if (tipo === 'RUT') {
                inp.placeholder = '12.345.678-K';
                inp.maxLength = 12;
            } else {
                inp.placeholder = 'Ej: A12345678';
                inp.maxLength = 20;
            }
        }

        function formatearDocumento(input, idSelect) {
            const tipo = document.getElementById(idSelect).value;
            if (tipo === 'PASAPORTE') {
                input.value = input.value.replace(/[^a-zA-Z0-9\-]/g, '').toUpperCase();
                return;
            }
            let valor = input.value.replace(/[^0-9kK]/g, '').toUpperCase();
            if (valor.length <= 1) {
                input.value = valor;
                return;
            }
            let cuerpo = valor.slice(0, -1);
            let dv = valor.slice(-1);
            cuerpo = cuerpo.replace(/\B(?=(\d{3})+(?!\d))/g, '.');
            input.value = `${cuerpo}-${dv}`;
        }

        function validarDocumento(doc, tipo) {
            if (!doc) return false;
            if (tipo === 'RUT') return /^\d{1,2}\.\d{3}\.\d{3}-[0-9K]$/.test(doc);
            return doc.trim().length >= 4;
        }

        // ==================== NAVEGACIÓN Y FORMULARIOS ====================
        function switchTab(tab) {
            document.querySelectorAll('.tab').forEach(t => t.classList.remove('active'));
            ['sec-ocr', 'sec-manual', 'sec-equipo', 'sec-historial', 'sec-editar'].forEach(id => {
                document.getElementById(id).style.display = 'none';
            });
            document.getElementById('mensaje').innerHTML = '';
            document.getElementById('panel-ingreso').style.display = (tab === 'ocr' || tab === 'manual') ? 'block' : 'none';

            if (tab === 'ocr') {
                document.querySelectorAll('.tab')[0].classList.add('active');
                document.getElementById('sec-ocr').style.display = 'block';
            } else if (tab === 'manual') {
                document.querySelectorAll('.tab')[1].classList.add('active');
                document.getElementById('sec-manual').style.display = 'block';
            } else if (tab === 'equipo') {
                document.querySelectorAll('.tab')[2].classList.add('active');
                document.getElementById('sec-equipo').style.display = 'block';
                cargarTransmisiones();
            } else if (tab === 'historial') {
                document.querySelectorAll('.tab')[3].classList.add('active');
                document.getElementById('sec-historial').style.display = 'block';
                cargarHistorial();
            }
        }

        function renderizarEtiquetaAlergeno(cod, info) {
            if (Array.isArray(info) && info.length > 1) {
                return `<b>[${cod.toUpperCase()}]</b> <span style="font-size:11.5px; color:#64748b;">(Mezcla)</span>
                        <ul class="lista-mezcla">${info.map(i => `<li>${i}</li>`).join('')}</ul>`;
            }
            const texto = Array.isArray(info) ? info[0] : info;
            return `<b>[${cod.toUpperCase()}]</b> ${texto}`;
        }

        function cargarFormularioPerfil(numPanel) {
            const select = document.getElementById(`select_perfil_${numPanel}`);
            const perfilKey = select.value;
            const div = document.getElementById(`contenedor_alergenos_${numPanel}`);
            div.innerHTML = '';
            if (!perfilKey || !perfilesDict[perfilKey]) return;

            const nombrePerfil = select.options[select.selectedIndex].text;
            div.innerHTML += `<div class="sub-header-panel">Panel ${numPanel}: ${nombrePerfil}</div>`;

            perfilesDict[perfilKey].codigos.forEach(cod => {
                const info = alergenosDict[cod.toLowerCase()] || cod;
                div.innerHTML += `
                    <div class="item-manual">
                        <div class="item-info">${renderizarEtiquetaAlergeno(cod, info)}</div>
                        <input type="text" class="val-manual-${numPanel}" data-cod="${cod}" placeholder="<0.35" value="<0.35">
                    </div>
                `;
            });
        }

        function obtenerDatosPaciente() {
            return {
                nombres: document.getElementById('nombres').value.trim(),
                apellidos: document.getElementById('apellidos').value.trim(),
                rut: document.getElementById('rut').value.trim(),
                tipo_doc: document.getElementById('tipo_doc').value,
                edad: document.getElementById('edad').value,
                num_examen: document.getElementById('num_examen').value.trim(),
                fecha: document.getElementById('fecha_manual').value
            };
        }

        function enviarOCR() {
            if (!usuarioActual) { verificarSesion(); return; }
            const pac = obtenerDatosPaciente();
            if (!pac.nombres || !pac.apellidos) { alert("Complete Nombres y Apellidos"); return; }
            if (!validarDocumento(pac.rut, pac.tipo_doc)) {
                alert(pac.tipo_doc === 'RUT' ? "Ingrese un RUT válido con puntos y guión (Ej: 12.345.678-K)" : "Ingrese un Pasaporte válido");
                return;
            }
            const fileInput1 = document.getElementById('foto_boleta_1');
            if (!fileInput1.files[0]) { alert("Seleccione al menos la imagen de la Boleta 1"); return; }

            const formData = new FormData();
            formData.append('imagen_1', fileInput1.files[0]);
            formData.append('perfil_manual_1', document.getElementById('select_perfil_ocr_1').value);

            const fileInput2 = document.getElementById('foto_boleta_2');
            if (fileInput2.files[0]) {
                formData.append('imagen_2', fileInput2.files[0]);
                formData.append('perfil_manual_2', document.getElementById('select_perfil_ocr_2').value);
            }
            Object.keys(pac).forEach(k => formData.append(k, pac[k]));

            document.getElementById('mensaje').innerHTML = "<span style='color:blue;'>Procesando OCR... ⏳</span>";
            fetch('/procesar_ocr', { method: 'POST', body: formData })
                .then(r => r.json())
                .then(d => {
                    if (d.no_auth) { verificarSesion(); return; }
                    mostrarResultado(d);
                });
        }

        function enviarManual() {
            if (!usuarioActual) { verificarSesion(); return; }
            const pac = obtenerDatosPaciente();
            if (!pac.nombres || !pac.apellidos) { alert("Complete Nombres y Apellidos"); return; }
            if (!validarDocumento(pac.rut, pac.tipo_doc)) {
                alert(pac.tipo_doc === 'RUT' ? "Ingrese un RUT válido con puntos y guión (Ej: 12.345.678-K)" : "Ingrese un Pasaporte válido");
                return;
            }
            const combo1 = document.getElementById('select_perfil_1');
            if (combo1.value === "") { alert("Seleccione al menos el Perfil Principal (1)"); return; }

            const resultados = [];
            const nombresPerfiles = [];

            Array.from(document.querySelectorAll('.val-manual-1')).forEach(inp => {
                resultados.push({ codigo: inp.dataset.cod, valor: inp.value });
            });
            nombresPerfiles.push(combo1.options[combo1.selectedIndex].text);

            const combo2 = document.getElementById('select_perfil_2');
            if (combo2.value !== "") {
                Array.from(document.querySelectorAll('.val-manual-2')).forEach(inp => {
                    resultados.push({ codigo: inp.dataset.cod, valor: inp.value });
                });
                nombresPerfiles.push(combo2.options[combo2.selectedIndex].text);
            }
            pac.perfil_nombre = nombresPerfiles.join(' + ');

            document.getElementById('mensaje').innerHTML = "<span style='color:blue;'>Generando PDF... ⏳</span>";
            fetch('/procesar_manual', {
                method: 'POST',
                headers: {'Content-Type': 'application/json'},
                body: JSON.stringify({ paciente: pac, resultados })
            })
            .then(r => r.json())
            .then(d => {
                if (d.no_auth) { verificarSesion(); return; }
                mostrarResultado(d);
            });
        }

        function mostrarResultado(d) {
            const msgDiv = document.getElementById('mensaje');
            if (d.success) {
                let html = `<span style='color:green;'>✅ Informe Guardado: <a href="/ver_informe/${encodeURIComponent(d.archivo)}?t=${Date.now()}" target="_blank">${d.archivo}</a></span>`;
                if (d.avisos && d.avisos.length > 0) {
                    html += `<div class="alerta-discordancia">
                        <b>⚠️ Aviso de Concordancia (Alérgenos promediados):</b>
                        <ul>${d.avisos.map(a => `<li>${a}</li>`).join('')}</ul>
                    </div>`;
                }
                msgDiv.innerHTML = html;
            } else {
                msgDiv.innerHTML = `<span style='color:red;'>❌ Error: ${d.error}</span>`;
            }
        }

        // ==================== HISTORIAL, EDICIÓN Y RESPALDOS ====================
        function cargarHistorial() {
            fetch('/api/informes')
                .then(r => r.json())
                .then(data => {
                    informesDisponibles = data;
                    renderizarTabla(data);
                });
        }

        function renderizarTabla(archivos) {
            const tbody = document.getElementById('tabla-informes');
            const ts = Date.now();
            tbody.innerHTML = archivos.map(f => {
                const urlPdf = `/ver_informe/${encodeURIComponent(f.archivo)}?t=${ts}`;
                const archEsc = f.archivo.replace(/'/g, "\\'");
                if (f.valido) {
                    let estadoHtml = `<span style="font-size:12px;">TM. ${f.creado_por || 'S/I'}</span>`;
                    if (f.version > 1) {
                        estadoHtml += `<br><span class="badge-ver">v${f.version} • Modif: TM. ${f.modificado_por}</span>`;
                    }
                    let btnResp = f.tiene_respaldos ? `<button class="btn-respaldo" onclick="verRespaldos('${archEsc}')">🕘 Respaldos</button>` : '';
                    return `<tr>
                        <td>${f.fecha}</td>
                        <td><b>${f.nombres} ${f.apellidos}</b></td>
                        <td>${f.rut}</td>
                        <td>${f.orden}</td>
                        <td>${estadoHtml}</td>
                        <td>
                            <div class="acciones-cell">
                                <a href="${urlPdf}" target="_blank" class="btn-ver">Abrir PDF</a>
                                <button class="btn-editar" onclick="abrirEditorInforme('${archEsc}')">✏️ Modificar</button>
                                ${btnResp}
                            </div>
                        </td>
                    </tr>`;
                } else {
                    return `<tr>
                        <td colspan="5">${f.archivo}</td>
                        <td><a href="${urlPdf}" target="_blank" class="btn-ver">Abrir PDF</a></td>
                    </tr>`;
                }
            }).join('');
        }

        function filtrarHistorial() {
            const texto = document.getElementById('buscador').value.toLowerCase();
            const filtrados = informesDisponibles.filter(f =>
                Object.values(f).join(' ').toLowerCase().includes(texto)
            );
            renderizarTabla(filtrados);
        }

        function abrirEditorInforme(nombreArchivo) {
            if (!usuarioActual) { verificarSesion(); return; }
            fetch(`/api/informe_detalle/${encodeURIComponent(nombreArchivo)}`)
                .then(r => r.json())
                .then(d => {
                    if (!d.success) { alert(d.error); return; }
                    const inf = d.datos;
                    document.getElementById('sec-historial').style.display = 'none';
                    document.getElementById('sec-editar').style.display = 'block';
                    document.getElementById('mensaje').innerHTML = '';

                    document.getElementById('edit_archivo_original').value = nombreArchivo;
                    document.getElementById('info-edicion-cabecera').innerText =
                        `Archivo actual: ${nombreArchivo} | Versión: v${inf.version || 1} | Emitido por: TM. ${inf.creado_por || 'No registrado'} | Modificando como: TM. ${usuarioActual}`;

                    document.getElementById('edit_nombres').value = inf.nombres || '';
                    document.getElementById('edit_apellidos').value = inf.apellidos || '';
                    document.getElementById('edit_tipo_doc').value = inf.tipo_doc || 'RUT';
                    document.getElementById('edit_rut').value = inf.rut || '';
                    if ((inf.tipo_doc || 'RUT') === 'RUT') {
                        formatearDocumento(document.getElementById('edit_rut'), 'edit_tipo_doc');
                    }
                    document.getElementById('edit_edad').value = inf.edad || '';
                    document.getElementById('edit_num_examen').value = inf.num_examen || '';
                    document.getElementById('edit_fecha_muestra').value = inf.fecha_muestra || '';
                    document.getElementById('edit_perfil_nombre').value = inf.perfil_nombre || '';
                    document.getElementById('edit_motivo').value = '';

                    const bloqueLegacy = document.getElementById('bloque-cargar-perfil-legacy');
                    if (inf.sin_datos_previos) {
                        bloqueLegacy.style.display = 'block';
                        document.getElementById('contenedor_edit_resultados').innerHTML = '<p style="color:#666; font-size:13px;">Seleccione un perfil arriba para cargar los alérgenos.</p>';
                    } else {
                        bloqueLegacy.style.display = 'none';
                        renderizarItemsEdicion(inf.resultados || []);
                    }
                });
        }

        function cargarAlergenosLegacyEnEditor() {
            const key = document.getElementById('edit_perfil_legacy').value;
            if (!key || !perfilesDict[key]) return;
            document.getElementById('edit_perfil_nombre').value = `${key} - ${perfilesDict[key].nombre}`;
            const items = perfilesDict[key].codigos.map(cod => {
                const info = alergenosDict[cod.toLowerCase()] || cod;
                return {
                    codigo: cod.toUpperCase(),
                    componentes: Array.isArray(info) ? info : [info],
                    valor_raw: '<0.35'
                };
            });
            renderizarItemsEdicion(items);
        }

        function renderizarItemsEdicion(lista) {
            const cont = document.getElementById('contenedor_edit_resultados');
            cont.innerHTML = lista.map((item, idx) => {
                const comps = item.componentes || [item.nombre || item.codigo];
                const valActual = item.valor_raw || (item.resultado ? item.resultado.replace('IU/mL', '').trim() : '<0.35');
                return `
                    <div class="item-manual">
                        <div class="item-info">${renderizarEtiquetaAlergeno(item.codigo, comps)}</div>
                        <input type="text" class="val-edit-item" data-cod="${item.codigo}" data-comps='${JSON.stringify(comps)}' value="${valActual}">
                    </div>
                `;
            }).join('');
        }

        function guardarModificacionInforme() {
            const tipoDoc = document.getElementById('edit_tipo_doc').value;
            const rutVal = document.getElementById('edit_rut').value.trim();
            if (!validarDocumento(rutVal, tipoDoc)) {
                alert(tipoDoc === 'RUT' ? "Ingrese un RUT válido con puntos y guión" : "Ingrese un Pasaporte válido");
                return;
            }

            const inputs = Array.from(document.querySelectorAll('.val-edit-item'));
            if (inputs.length === 0) {
                alert("El informe debe contener al menos un alérgeno para guardarse.");
                return;
            }

            const resultadosEditados = inputs.map(inp => ({
                codigo: inp.dataset.cod,
                componentes: JSON.parse(inp.dataset.comps || '[]'),
                valor: inp.value
            }));

            const payload = {
                archivo_original: document.getElementById('edit_archivo_original').value,
                nombres: document.getElementById('edit_nombres').value.trim(),
                apellidos: document.getElementById('edit_apellidos').value.trim(),
                tipo_doc: tipoDoc,
                rut: rutVal,
                edad: document.getElementById('edit_edad').value,
                num_examen: document.getElementById('edit_num_examen').value.trim(),
                fecha_muestra: document.getElementById('edit_fecha_muestra').value.trim(),
                perfil_nombre: document.getElementById('edit_perfil_nombre').value.trim(),
                motivo: document.getElementById('edit_motivo').value.trim(),
                resultados: resultadosEditados
            };

            fetch('/modificar_informe', {
                method: 'POST',
                headers: {'Content-Type': 'application/json'},
                body: JSON.stringify(payload)
            })
            .then(r => r.json())
            .then(d => {
                if (d.no_auth) { verificarSesion(); return; }
                if (d.success) {
                    switchTab('historial');
                    mostrarResultado(d);
                } else {
                    alert("Error al modificar: " + d.error);
                }
            });
        }

        function verRespaldos(nombreArchivo) {
            fetch(`/api/informe_detalle/${encodeURIComponent(nombreArchivo)}`)
                .then(r => r.json())
                .then(d => {
                    if (!d.success) return;
                    const hist = d.datos.historial_modificaciones || [];
                    const div = document.getElementById('contenido-respaldos');
                    if (!hist.length) {
                        div.innerHTML = '<p>No hay respaldos registrados.</p>';
                    } else {
                        div.innerHTML = hist.map(h => `
                            <div style="border-bottom:1px solid #eee; padding:8px 0; display:flex; justify-content:space-between; align-items:center; gap:10px;">
                                <div>
                                    <b>Versión respaldada: v${h.version_anterior}</b><br>
                                    <span>Modificado por: <b>TM. ${h.usuario}</b> el ${h.fecha}</span>
                                    ${h.motivo ? `<br><i style="color:#555;">Motivo: ${h.motivo}</i>` : ''}
                                </div>
                                <a href="/ver_respaldo/${encodeURIComponent(h.archivo_respaldo)}" target="_blank" class="btn-ver">Ver PDF v${h.version_anterior}</a>
                            </div>
                        `).join('');
                    }
                    document.getElementById('modal-respaldos').style.display = 'flex';
                });
        }

        function cargarTransmisiones() {
            fetch('/api/transmisiones')
                .then(r => r.json())
                .then(data => {
                    const div = document.getElementById('lista-transmisiones');
                    if (!data.length) {
                        div.innerHTML = '<p style="color:#666; text-align:center;">Aún no se han recibido transmisiones desde el equipo.</p>';
                        return;
                    }
                    div.innerHTML = data.map(t => `
                        <div style="margin-bottom: 12px;">
                            <div style="font-size: 12px; color: #555; margin-bottom: 4px;">
                                <b>📅 ${t.fecha}</b> — Origen: ${t.ip}
                            </div>
                            <div class="trama-box">${t.datos}</div>
                        </div>
                    `).join('');
                });
        }
    </script>
</body>
</html>
"""


# ==================== RUTAS FLASK ====================

@app.route('/')
def index():
    alergenos = cargar_json_estatico('alergenos.json')
    perfiles = cargar_json_estatico('perfiles.json')
    lab_info = cargar_laboratorio()
    cargar_usuarios()
    return render_template_string(
        HTML_PAGE,
        alergenos=alergenos,
        perfiles=perfiles,
        lab_info=lab_info,
        ip_local=obtener_ip_local(),
        puerto_equipo=PUERTO_EQUIPO
    )


@app.route('/logo.png')
def serve_logo():
    ruta = obtener_ruta_logo()
    if ruta:
        return send_from_directory(os.path.dirname(ruta), os.path.basename(ruta))
    return "", 404


@app.route('/ping')
def ping():
    return jsonify({"status": "ok", "usuario": session.get('usuario_nombre')})


# --- Rutas de Autenticación ---

@app.route('/api/auth/estado')
def auth_estado():
    usuarios = cargar_usuarios()
    resumen = [{"nombre": u["nombre"], "tiene_clave": bool(u.get("password_hash"))} for u in usuarios]
    usuario_actual = session.get('usuario_nombre')
    return jsonify({
        "autenticado": bool(usuario_actual),
        "usuario": usuario_actual,
        "usuarios": resumen
    })


@app.route('/api/auth/login', methods=['POST'])
def auth_login():
    data = request.get_json() or {}
    nombre = str(data.get('nombre', '')).strip()
    password = str(data.get('password', ''))

    usuarios = cargar_usuarios()
    for u in usuarios:
        if u['nombre'].lower() == nombre.lower():
            if not u.get('password_hash'):
                if len(password) < 4:
                    return jsonify({"success": False, "error": "La contraseña debe tener al menos 4 caracteres"})
                u['password_hash'] = generate_password_hash(password)
                guardar_usuarios(usuarios)
                session['usuario_nombre'] = u['nombre']
                return jsonify({"success": True, "usuario": u['nombre']})

            if check_password_hash(u['password_hash'], password):
                session['usuario_nombre'] = u['nombre']
                return jsonify({"success": True, "usuario": u['nombre']})
            return jsonify({"success": False, "error": "Contraseña incorrecta"})

    return jsonify({"success": False, "error": "Usuario no encontrado"})


@app.route('/api/auth/registro', methods=['POST'])
def auth_registro():
    data = request.get_json() or {}
    nombre = str(data.get('nombre', '')).strip()
    password = str(data.get('password', ''))

    if not nombre or len(password) < 4:
        return jsonify({"success": False, "error": "Complete nombre y una contraseña de mínimo 4 caracteres"})

    usuarios = cargar_usuarios()
    if any(u['nombre'].lower() == nombre.lower() for u in usuarios):
        return jsonify({"success": False, "error": "Ese profesional ya se encuentra registrado"})

    usuarios.append({
        "nombre": nombre,
        "password_hash": generate_password_hash(password),
        "creado_en": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    })
    guardar_usuarios(usuarios)
    session['usuario_nombre'] = nombre
    return jsonify({"success": True, "usuario": nombre})


@app.route('/api/auth/cambiar_clave', methods=['POST'])
def auth_cambiar_clave():
    usuario_actual = session.get('usuario_nombre')
    if not usuario_actual:
        return jsonify({"success": False, "error": "Sesión no iniciada"})

    data = request.get_json() or {}
    actual = str(data.get('actual', ''))
    nueva = str(data.get('nueva', ''))
    if len(nueva) < 4:
        return jsonify({"success": False, "error": "La nueva contraseña debe tener mínimo 4 caracteres"})

    usuarios = cargar_usuarios()
    for u in usuarios:
        if u['nombre'] == usuario_actual:
            if u.get('password_hash') and not check_password_hash(u['password_hash'], actual):
                return jsonify({"success": False, "error": "La contraseña actual no es correcta"})
            u['password_hash'] = generate_password_hash(nueva)
            guardar_usuarios(usuarios)
            return jsonify({"success": True})

    return jsonify({"success": False, "error": "Usuario no encontrado"})


@app.route('/api/auth/logout', methods=['POST'])
def auth_logout():
    session.pop('usuario_nombre', None)
    return jsonify({"success": True})


# --- Rutas de Configuración del Laboratorio ---

@app.route('/api/laboratorio', methods=['GET', 'POST'])
def api_laboratorio():
    if request.method == 'GET':
        return jsonify(cargar_laboratorio())

    if not session.get('usuario_nombre'):
        return jsonify({"success": False, "error": "Debe iniciar sesión"}), 401

    datos = request.get_json() or {}
    actualizado = guardar_laboratorio(datos)
    return jsonify({"success": True, "lab": actualizado})


# --- Rutas de Informes, Edición y Respaldos ---

@app.route('/api/transmisiones')
def api_transmisiones():
    return jsonify(transmisiones_recibidas)


@app.route('/abrir_carpeta')
def abrir_carpeta():
    try:
        tipo = request.args.get('tipo', 'informes')
        destino = app.config['BACKUP_FOLDER'] if tipo == 'respaldos' else app.config['REPORTS_FOLDER']
        os.startfile(destino)
        return jsonify({'success': True})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})


@app.route('/api/informes')
def listar_informes():
    try:
        carpeta = app.config['REPORTS_FOLDER']
        archivos = [f for f in os.listdir(carpeta) if f.endswith('.pdf')]
        archivos.sort(key=lambda x: os.path.getmtime(os.path.join(carpeta, x)), reverse=True)

        lista_info = []
        for f in archivos:
            ruta_completa = os.path.join(carpeta, f)
            fecha_hora = datetime.fromtimestamp(os.path.getmtime(ruta_completa)).strftime('%Y-%m-%d %H:%M')
            ruta_json = os.path.join(app.config['DATOS_FOLDER'], f[:-4] + '.json')

            meta_extra = {}
            if os.path.exists(ruta_json):
                try:
                    with open(ruta_json, 'r', encoding='utf-8') as jf:
                        meta_extra = json.load(jf)
                except Exception:
                    pass

            partes = f[:-4].split('__')
            if meta_extra:
                lista_info.append({
                    "valido": True,
                    "archivo": f,
                    "fecha": fecha_hora,
                    "nombres": meta_extra.get('nombres', ''),
                    "apellidos": meta_extra.get('apellidos', ''),
                    "rut": meta_extra.get('rut', ''),
                    "orden": meta_extra.get('num_examen', ''),
                    "creado_por": meta_extra.get('creado_por', ''),
                    "version": meta_extra.get('version', 1),
                    "modificado_por": meta_extra.get('modificado_por', ''),
                    "tiene_respaldos": bool(meta_extra.get('historial_modificaciones'))
                })
            elif len(partes) == 5:
                lista_info.append({
                    "valido": True,
                    "archivo": f,
                    "fecha": fecha_hora,
                    "nombres": partes[1].replace('-', ' '),
                    "apellidos": partes[2].replace('-', ' '),
                    "rut": partes[3],
                    "orden": partes[4],
                    "creado_por": "Versión previa",
                    "version": 1,
                    "modificado_por": "",
                    "tiene_respaldos": False
                })
            else:
                lista_info.append({"valido": False, "archivo": f})
        return jsonify(lista_info)
    except Exception:
        return jsonify([])


@app.route('/api/informe_detalle/<path:nombre_archivo>')
def detalle_informe(nombre_archivo):
    nombre_seguro = os.path.basename(nombre_archivo)
    ruta_pdf = os.path.join(app.config['REPORTS_FOLDER'], nombre_seguro)
    if not os.path.exists(ruta_pdf):
        return jsonify({"success": False, "error": "Informe no encontrado"})

    ruta_json = os.path.join(app.config['DATOS_FOLDER'], nombre_seguro[:-4] + '.json')
    if os.path.exists(ruta_json):
        with open(ruta_json, 'r', encoding='utf-8') as f:
            return jsonify({"success": True, "datos": json.load(f)})

    # Soporte para informes antiguos sin archivo JSON asociado
    partes = nombre_seguro[:-4].split('__')
    datos_legacy = {
        "archivo_pdf": nombre_seguro,
        "fecha_archivo": partes[0] if len(partes) == 5 else datetime.now().strftime("%Y-%m-%d"),
        "nombres": partes[1].replace('-', ' ') if len(partes) == 5 else "",
        "apellidos": partes[2].replace('-', ' ') if len(partes) == 5 else "",
        "rut": partes[3] if len(partes) == 5 else "",
        "tipo_doc": "RUT",
        "edad": "",
        "num_examen": partes[4] if len(partes) == 5 else "",
        "fecha_muestra": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "perfil_nombre": "",
        "creado_por": "Registro previo",
        "version": 1,
        "sin_datos_previos": True,
        "resultados": []
    }
    return jsonify({"success": True, "datos": datos_legacy})


@app.route('/ver_informe/<path:nombre_archivo>')
def ver_informe(nombre_archivo):
    resp = send_from_directory(app.config['REPORTS_FOLDER'], os.path.basename(nombre_archivo))
    resp.headers['Cache-Control'] = 'no-store, no-cache, must-revalidate, max-age=0'
    return resp


@app.route('/ver_respaldo/<path:nombre_archivo>')
def ver_respaldo(nombre_archivo):
    resp = send_from_directory(app.config['BACKUP_FOLDER'], os.path.basename(nombre_archivo))
    resp.headers['Cache-Control'] = 'no-store, no-cache, must-revalidate, max-age=0'
    return resp


@app.route('/procesar_ocr', methods=['POST'])
def procesar_ocr():
    usuario_actual = session.get('usuario_nombre')
    if not usuario_actual:
        return jsonify({'success': False, 'no_auth': True, 'error': 'Sesión expirada'}), 401

    try:
        dict_alergenos = cargar_json_estatico('alergenos.json')
        perfiles_dict = cargar_json_estatico('perfiles.json')
        nombres = request.form.get('nombres', 'Sin Nombre').strip()
        apellidos = request.form.get('apellidos', 'Sin Apellido').strip()
        rut = request.form.get('rut', 'Sin RUT').strip()
        tipo_doc = request.form.get('tipo_doc', 'RUT')
        edad = request.form.get('edad', '')
        num_examen = request.form.get('num_examen', 'SN').strip()
        fecha_manual = request.form.get('fecha')

        resultados_totales = []
        nombres_perfiles = []

        file1 = request.files.get('imagen_1')
        perfil_manual_1 = request.form.get('perfil_manual_1')
        res1, fecha_ocr1, perf1 = extraer_desde_archivo(file1, dict_alergenos, perfiles_dict, perfil_manual_1)
        resultados_totales.extend(res1)

        titulo1 = f"{perf1} - {perfiles_dict[perf1]['nombre']}" if (perf1 and perf1 in perfiles_dict) else (perf1 or "Panel 1")
        nombres_perfiles.append(titulo1)

        file2 = request.files.get('imagen_2')
        if file2 and file2.filename != '':
            perfil_manual_2 = request.form.get('perfil_manual_2')
            res2, _, perf2 = extraer_desde_archivo(file2, dict_alergenos, perfiles_dict, perfil_manual_2)
            resultados_totales.extend(res2)
            titulo2 = f"{perf2} - {perfiles_dict[perf2]['nombre']}" if (perf2 and perf2 in perfiles_dict) else (perf2 or "Panel 2")
            nombres_perfiles.append(titulo2)

        resultados_finales, avisos = consolidar_resultados(resultados_totales)
        fecha_final = fecha_manual.replace('T', ' ') if fecha_manual else fecha_ocr1

        meta = {
            "nombres": nombres,
            "apellidos": apellidos,
            "rut": rut,
            "tipo_doc": tipo_doc,
            "edad": edad,
            "num_examen": num_examen,
            "fecha_muestra": fecha_final,
            "perfil_nombre": " + ".join(nombres_perfiles),
            "creado_por": usuario_actual,
            "fecha_creacion": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "version": 1,
            "modificado_por": None,
            "fecha_modificacion": None,
            "historial_modificaciones": [],
            "resultados": resultados_finales
        }

        pdf_nom = generar_pdf_y_datos(meta)
        return jsonify({'success': True, 'archivo': pdf_nom, 'avisos': avisos})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})


@app.route('/procesar_manual', methods=['POST'])
def procesar_manual():
    usuario_actual = session.get('usuario_nombre')
    if not usuario_actual:
        return jsonify({'success': False, 'no_auth': True, 'error': 'Sesión expirada'}), 401

    try:
        dict_alergenos = cargar_json_estatico('alergenos.json')
        data = request.get_json() or {}
        pac = data['paciente']
        fecha_raw = pac.get('fecha', '')
        fecha_final = fecha_raw.replace('T', ' ') if fecha_raw else datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        resultados_totales = []
        for item in data.get('resultados', []):
            resultados_totales.append(construir_item_resultado(item['codigo'], item['valor'], dict_alergenos))

        resultados_finales, avisos = consolidar_resultados(resultados_totales)

        meta = {
            "nombres": pac.get('nombres', 'Sin Nombre'),
            "apellidos": pac.get('apellidos', 'Sin Apellido'),
            "rut": pac.get('rut', 'Sin RUT'),
            "tipo_doc": pac.get('tipo_doc', 'RUT'),
            "edad": pac.get('edad', ''),
            "num_examen": pac.get('num_examen', 'SN'),
            "fecha_muestra": fecha_final,
            "perfil_nombre": pac.get('perfil_nombre', 'Ingreso Manual'),
            "creado_por": usuario_actual,
            "fecha_creacion": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "version": 1,
            "modificado_por": None,
            "fecha_modificacion": None,
            "historial_modificaciones": [],
            "resultados": resultados_finales
        }

        pdf_nom = generar_pdf_y_datos(meta)
        return jsonify({'success': True, 'archivo': pdf_nom, 'avisos': avisos})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})


@app.route('/modificar_informe', methods=['POST'])
def modificar_informe():
    usuario_actual = session.get('usuario_nombre')
    if not usuario_actual:
        return jsonify({'success': False, 'no_auth': True, 'error': 'Debe iniciar sesión'}), 401

    try:
        dict_alergenos = cargar_json_estatico('alergenos.json')
        data = request.get_json() or {}
        archivo_orig = os.path.basename(data.get('archivo_original', ''))
        ruta_pdf_orig = os.path.join(app.config['REPORTS_FOLDER'], archivo_orig)
        if not archivo_orig or not os.path.exists(ruta_pdf_orig):
            return jsonify({'success': False, 'error': 'El archivo original no existe'})

        ruta_json_orig = os.path.join(app.config['DATOS_FOLDER'], archivo_orig[:-4] + '.json')
        meta_previa = {}
        if os.path.exists(ruta_json_orig):
            with open(ruta_json_orig, 'r', encoding='utf-8') as f:
                meta_previa = json.load(f)

        version_anterior = int(meta_previa.get('version', 1))
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")

        # 1. Guardar respaldo intacto del PDF (y JSON) anterior
        nombre_respaldo_pdf = f"{archivo_orig[:-4]}__v{version_anterior}__{stamp}.pdf"
        shutil.copy2(ruta_pdf_orig, os.path.join(app.config['BACKUP_FOLDER'], nombre_respaldo_pdf))
        if os.path.exists(ruta_json_orig):
            shutil.copy2(ruta_json_orig, os.path.join(app.config['BACKUP_FOLDER'], f"{archivo_orig[:-4]}__v{version_anterior}__{stamp}.json"))

        # 2. Reconstruir resultados actualizados
        nuevos_resultados = []
        for item in data.get('resultados', []):
            cod = str(item.get('codigo', '')).strip()
            val_str = str(item.get('valor', '<0.35')).strip() or '<0.35'
            val_sin_u = val_str.replace('IU/mL', '').strip()
            val_fmt = val_str if 'IU' in val_str else f"{val_sin_u} IU/mL"
            comps = item.get('componentes')
            if not comps:
                info = dict_alergenos.get(cod.lower(), f"Código {cod.upper()}")
                comps = info if isinstance(info, list) else [str(info)]

            nuevos_resultados.append({
                "codigo": cod.upper(),
                "componentes": comps,
                "valor_raw": val_sin_u,
                "resultado": val_fmt,
                "nivel": calcular_nivel_alergia(val_sin_u)
            })

        ahora_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        historial = meta_previa.get('historial_modificaciones', [])
        historial.append({
            "version_anterior": version_anterior,
            "archivo_respaldo": nombre_respaldo_pdf,
            "usuario": usuario_actual,
            "fecha": ahora_str,
            "motivo": data.get('motivo', '').strip()
        })

        nueva_meta = {
            "fecha_archivo": meta_previa.get('fecha_archivo') or archivo_orig.split('__')[0],
            "nombres": data.get('nombres', 'Sin Nombre'),
            "apellidos": data.get('apellidos', 'Sin Apellido'),
            "rut": data.get('rut', 'Sin RUT'),
            "tipo_doc": data.get('tipo_doc', 'RUT'),
            "edad": data.get('edad', ''),
            "num_examen": data.get('num_examen', 'SN'),
            "fecha_muestra": data.get('fecha_muestra') or ahora_str,
            "perfil_nombre": data.get('perfil_nombre', ''),
            "creado_por": meta_previa.get('creado_por', usuario_actual),
            "fecha_creacion": meta_previa.get('fecha_creacion', ahora_str),
            "version": version_anterior + 1,
            "modificado_por": usuario_actual,
            "fecha_modificacion": ahora_str,
            "historial_modificaciones": historial,
            "resultados": nuevos_resultados
        }

        nuevo_pdf_nom = generar_pdf_y_datos(nueva_meta)

        # Si cambiaron datos identificatorios (nombre, RUT u orden) y el nombre del archivo cambió, limpiar el activo viejo
        if nuevo_pdf_nom != archivo_orig:
            if os.path.exists(ruta_pdf_orig):
                os.remove(ruta_pdf_orig)
            if os.path.exists(ruta_json_orig):
                os.remove(ruta_json_orig)

        return jsonify({'success': True, 'archivo': nuevo_pdf_nom, 'avisos': []})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})


def iniciar_servidor():
    app.run(host='0.0.0.0', port=PUERTO_WEB)


if __name__ == '__main__':
    lab_inicial = cargar_laboratorio()
    titulo_ventana = f"Sistema iSIA - {lab_inicial['nombre']}" if lab_inicial['nombre'] else "Sistema iSIA IFI-100"

    hilo_web = threading.Thread(target=iniciar_servidor, daemon=True)
    hilo_web.start()

    hilo_equipo = threading.Thread(target=iniciar_receptor_equipo, daemon=True)
    hilo_equipo.start()

    webview.create_window(titulo_ventana, f'http://127.0.0.1:{PUERTO_WEB}', width=1120, height=860)
    webview.start()
