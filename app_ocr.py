import os
import sys
import re
import json
import socket
import threading
from datetime import datetime
from flask import Flask, render_template_string, request, jsonify, send_from_directory
from fpdf import FPDF
import pytesseract
from PIL import Image, ImageEnhance, ImageOps
import webview

pytesseract.pytesseract.tesseract_cmd = r'C:\Program Files\Tesseract-OCR\tesseract.exe'

PUERTO_WEB = 58432
PUERTO_EQUIPO = 58433
LAB_NOMBRE = "LabWork"

# Identificar la ruta de instalación (lectura) y la ruta de usuario (escritura)
if getattr(sys, 'frozen', False):
    APP_DIR = os.path.dirname(sys.executable)
else:
    APP_DIR = os.path.dirname(os.path.abspath(__file__))

RUTA_DOCS = os.path.join(os.path.expanduser('~'), 'Documents', 'Sistema_iSIA')

app = Flask(__name__)
app.config['UPLOAD_FOLDER'] = os.path.join(RUTA_DOCS, 'uploads')
app.config['REPORTS_FOLDER'] = os.path.join(RUTA_DOCS, 'Historial_Informes')

os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)
os.makedirs(app.config['REPORTS_FOLDER'], exist_ok=True)

# Almacenamiento en memoria y archivo para transmisiones del equipo
TRANSMISIONES_FILE = os.path.join(RUTA_DOCS, 'transmisiones_equipo.json')
transmisiones_recibidas = []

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
    # Mantener las últimas 50 transmisiones
    del transmisiones_recibidas[50:]
    try:
        with open(TRANSMISIONES_FILE, 'w', encoding='utf-8') as f:
            json.dump(transmisiones_recibidas, f, ensure_ascii=False, indent=4)
    except Exception:
        pass

def iniciar_receptor_equipo():
    """Servidor TCP en segundo plano para recibir tramas del analizador iSIA IFI-100"""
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
                    # Responder ACK (0x06) si el equipo usa protocolo ASTM (ENQ 0x05 o STX 0x02)
                    if b'\x05' in data or b'\x02' in data:
                        conn.sendall(b'\x06')
                except socket.timeout:
                    break
            conn.close()

            if chunks:
                raw_bytes = b''.join(chunks)
                texto = raw_bytes.decode('utf-8', errors='replace')
                # Limpiar caracteres de control no imprimibles para visualización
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

def cargar_json(nombre_archivo):
    ruta = os.path.join(RUTA_DOCS if nombre_archivo == 'tecnologos.json' else APP_DIR, nombre_archivo)
    try:
        with open(ruta, 'r', encoding='utf-8') as f:
            data = json.load(f)
            if nombre_archivo == 'alergenos.json' and isinstance(data, dict):
                return {k.lower(): v for k, v in data.items()}
            return data
    except Exception:
        return [] if nombre_archivo == 'tecnologos.json' else {}

def calcular_nivel_alergia(valor_str):
    try:
        val_clean = re.sub(r'[^\d\.]', '', valor_str.replace(',', '.'))
        if not val_clean: return "0 - Negativo (<0.35 IU/mL)"
        val = float(val_clean)
        
        if '<' in valor_str or val < 0.35: return "0 - Negativo (<0.35 IU/mL)"
        elif 0.35 <= val < 0.70: return "1 - Muy Bajo (0.35 - 0.70 IU/mL)"
        elif 0.70 <= val < 3.50: return "2 - Bajo (0.70 - 3.50 IU/mL)"
        elif 3.50 <= val < 17.50: return "3 - Moderado (3.50 - 17.50 IU/mL)"
        elif 17.50 <= val < 50.00: return "4 - Alto (17.50 - 50.00 IU/mL)"
        elif 50.00 <= val <= 100.00: return "5 - Muy Alto (50.00 - 100.00 IU/mL)"
        else: return "6 - Positivo Alto (>100 IU/mL)"
    except:
        return "No determinado"

def extraer_numero(valor_str):
    val_clean = re.sub(r'[^\d\.]', '', str(valor_str).replace(',', '.'))
    try:
        return float(val_clean)
    except:
        return 0.0

def consolidar_resultados(lista_resultados):
    consolidados = {}
    avisos = []

    for item in lista_resultados:
        clave = (item['codigo'].upper(), item['nombre'].strip().lower())
        
        if clave not in consolidados:
            consolidados[clave] = item.copy()
        else:
            prev = consolidados[clave]
            res1 = prev['resultado'].replace('IU/mL', '').strip()
            res2 = item['resultado'].replace('IU/mL', '').strip()
            
            num1 = extraer_numero(res1)
            num2 = extraer_numero(res2)
            ambos_menor = ('<' in res1) and ('<' in res2)
            ninguno_menor = ('<' not in res1) and ('<' not in res2)
            
            concordantes = (abs(num1 - num2) < 0.001) and (ambos_menor or ninguno_menor)
            
            if not concordantes:
                promedio = (num1 + num2) / 2.0
                val_prom_str = f"{promedio:.2f}"
                prev['resultado'] = f"{val_prom_str} IU/mL"
                prev['nivel'] = calcular_nivel_alergia(val_prom_str)
                avisos.append(
                    f"[{item['codigo']}] {item['nombre']}: valores discordantes ({res1} vs {res2}) → promediado a {val_prom_str} IU/mL"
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
        if not linea_limpia: continue
        match_val = re.search(r'([<>]?\s*\d+[\.,]\d+|>\s*\d+)', linea_limpia)
        if match_val and any(kw in linea_limpia for kw in ['Negative', 'Positive', 'Level', '0', '1', '2', '3', '4', '5', '6']) and not 'Test' in linea_limpia and not 'IU/mL' in linea_limpia:
            valores_extraidos.append(match_val.group(1).replace(' ', '').replace(',', '.'))

    if perfil_final and perfil_final in perfiles_dict:
        for i, cod in enumerate(perfiles_dict[perfil_final]['codigos']):
            val = valores_extraidos[i] if i < len(valores_extraidos) else "<0.35"
            nivel = calcular_nivel_alergia(val)
            info_alergeno = diccionario_alergenos.get(cod.lower(), f"Código {cod.upper()}")
            
            if isinstance(info_alergeno, list):
                for sub_item in info_alergeno:
                    resultados.append({'codigo': cod.upper(), 'nombre': sub_item, 'resultado': f"{val} IU/mL", 'nivel': nivel})
            else:
                resultados.append({'codigo': cod.upper(), 'nombre': info_alergeno, 'resultado': f"{val} IU/mL", 'nivel': nivel})
    else:
        for i, val in enumerate(valores_extraidos):
            resultados.append({'codigo': f"ITEM-{i+1:02d}", 'nombre': f"Alérgeno Posición {i+1:02d}", 'resultado': f"{val} IU/mL", 'nivel': calcular_nivel_alergia(val)})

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

def crear_pdf(nombres, apellidos, rut, tipo_doc, edad, num_examen, fecha_muestra, resultados, tecnologo, perfil_nombre):
    fecha_file = datetime.now().strftime("%Y-%m-%d")
    nombres_cl = nombres.replace(' ', '-').replace('_', '')
    apellidos_cl = apellidos.replace(' ', '-').replace('_', '')
    rut_cl = re.sub(r'[^A-Za-z0-9]', '', rut)
    
    nombre_archivo = f"{fecha_file}__{nombres_cl}__{apellidos_cl}__{rut_cl}__{num_examen}.pdf"
    ruta_pdf = os.path.join(app.config['REPORTS_FOLDER'], nombre_archivo)
    
    pdf = FPDF()
    pdf.add_page()
    
    ruta_logo = os.path.join(APP_DIR, 'logo.png')
    if os.path.exists(ruta_logo):
        pdf.image(ruta_logo, x=10, y=8, w=20)
        pdf.set_xy(35, 10)
        pdf.set_font("Arial", 'B', 14)
        pdf.cell(145, 6, txt=LAB_NOMBRE.upper(), ln=True, align='L')
        pdf.set_x(35)
        pdf.set_font("Arial", 'I', 9)
        pdf.cell(145, 5, txt="Laboratorio Clínico & Biología Molecular", ln=True, align='L')
        pdf.ln(8)
    else:
        pdf.set_font("Arial", 'B', 14)
        pdf.cell(190, 7, txt=LAB_NOMBRE.upper(), ln=True, align='C')
        pdf.set_font("Arial", 'I', 9)
        pdf.cell(190, 5, txt="Laboratorio Clínico & Biología Molecular", ln=True, align='C')
        pdf.ln(3)

    pdf.line(10, pdf.get_y(), 200, pdf.get_y())
    pdf.ln(4)
    
    pdf.set_font("Arial", 'B', 13)
    pdf.cell(190, 7, txt="INFORME DE PANEL DE ALERGIAS (iSIA IFI-100)", ln=True, align='C')
    pdf.ln(2)
    
    nombre_completo = f"{nombres} {apellidos}"
    etiqueta_doc = "Pasaporte" if tipo_doc == "PASAPORTE" else "RUT"
    pdf.set_font("Arial", 'B', 9)
    pdf.cell(95, 5, txt=f"Paciente: {nombre_completo}", border=0)
    pdf.cell(95, 5, txt=f"{etiqueta_doc}: {rut}", border=0, ln=True)
    pdf.cell(95, 5, txt=f"Edad: {edad} años", border=0)
    pdf.cell(95, 5, txt=f"Nº Examen / Orden: {num_examen}", border=0, ln=True)
    pdf.cell(95, 5, txt=f"Fecha / Hora Análisis: {fecha_muestra}", border=0)
    
    perfil_disp = perfil_nombre[:52] + '...' if len(perfil_nombre) > 55 else perfil_nombre
    pdf.cell(95, 5, txt=f"Perfil iSIA: {perfil_disp}", border=0, ln=True)
    
    pdf.ln(2)
    pdf.line(10, pdf.get_y(), 200, pdf.get_y())
    pdf.ln(4)
    
    pdf.set_font("Arial", 'B', 8)
    pdf.cell(85, 7, txt="Alérgeno / Componente", border='B', align='L')
    pdf.cell(35, 7, txt="Resultado", border='B', align='C')
    pdf.cell(70, 7, txt="Nivel de Alergia (Clase)", border='B', align='C', ln=True)
    
    pdf.set_font("Arial", size=7)
    for res in resultados:
        nombre_disp = res['nombre'][:48] + '...' if len(res['nombre']) > 50 else res['nombre']
        clase = int(re.search(r'^(\d)', res['nivel']).group(1)) if re.search(r'^(\d)', res['nivel']) else 0
        asteriscos = '*' * clase if clase > 0 else ''
        resultado_txt = f"{res['resultado']} {asteriscos}".strip()
            
        pdf.cell(85, 6, txt=f"[{res['codigo']}] {nombre_disp}", border='B')
        pdf.cell(35, 6, txt=resultado_txt, border='B', align='C')
        pdf.cell(70, 6, txt=res['nivel'], border='B', align='C', ln=True)
            
    if pdf.get_y() > 250:
        pdf.add_page()
        
    pdf.ln(12)
    y_firma = pdf.get_y()
    pdf.line(65, y_firma, 145, y_firma)
    pdf.ln(2)
    
    pdf.set_font("Arial", 'B', 9)
    pdf.cell(190, 5, txt=f"Validado por: TM. {tecnologo}", ln=True, align='C')
    pdf.set_font("Arial", 'I', 8)
    pdf.cell(190, 4, txt="Tecnólogo Médico - Firma / Timbre", ln=True, align='C')

    pdf.output(ruta_pdf)
    return nombre_archivo

HTML_PAGE = """
<!DOCTYPE html>
<html lang="es">
<head>
    <meta charset="UTF-8">
    <title>Sistema de Informes de Alergia</title>
    <style>
        body { font-family: 'Segoe UI', Arial, sans-serif; background: #eef2f5; margin: 0; padding: 20px; }
        .box { background: white; max-width: 880px; margin: auto; padding: 25px; border-radius: 10px; box-shadow: 0 4px 15px rgba(0,0,0,0.1); position: relative; }
        
        .header-top { display: flex; align-items: center; margin-bottom: 20px; }
        .logo-img { height: 65px; margin-right: 15px; border-radius: 5px; }
        .header-text h2 { color: #2c3e50; margin: 0; text-align: left; font-size: 22px; }
        .header-text h4 { color: #666; margin: 5px 0 0 0; text-align: left; font-weight: normal; font-size: 15px; }
        
        .status-container { position: absolute; top: 25px; right: 25px; display: flex; align-items: center; font-weight: bold; font-size: 13px; }
        .dot { height: 12px; width: 12px; background-color: #dc3545; border-radius: 50%; display: inline-block; margin-right: 6px; box-shadow: 0 0 5px rgba(0,0,0,0.2); }
        .tabs { display: flex; margin-bottom: 20px; border-bottom: 2px solid #ddd; }
        .tab { flex: 1; padding: 12px; text-align: center; cursor: pointer; font-weight: bold; background: #f8f9fa; border-right: 1px solid #ddd; font-size: 14px; }
        .tab:last-child { border-right: none; }
        .tab.active { background: #007bff; color: white; }
        .grid { display: grid; grid-template-columns: 1fr 1fr 1fr; gap: 10px; margin-bottom: 15px; }
        .grid-2 { display: grid; grid-template-columns: 1fr 1fr; gap: 15px; margin-bottom: 15px; }
        .doc-group { display: flex; gap: 5px; }
        .doc-group select { width: 42%; font-size: 12px; padding: 6px; }
        .doc-group input { width: 58%; }
        .panel-card { background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 8px; padding: 12px; margin-bottom: 12px; }
        .panel-card-opt { background: #f4f8f6; border: 1px dashed #94b8a3; border-radius: 8px; padding: 12px; margin-bottom: 12px; }
        .panel-title { font-weight: bold; color: #1e293b; margin-bottom: 8px; font-size: 14px; display: block; }
        .sub-header-panel { background: #e2e8f0; color: #1e293b; font-weight: bold; padding: 6px 10px; border-radius: 4px; margin: 10px 0 6px 0; font-size: 13px; }
        input, select { width: 100%; padding: 8px; border: 1px solid #ccc; border-radius: 5px; box-sizing: border-box; }
        button { width: 100%; padding: 10px; background: #28a745; color: white; border: none; border-radius: 5px; font-weight: bold; font-size: 15px; cursor: pointer; margin-top: 10px; }
        button:hover { background: #218838; }
        .btn-secundario { background: #6c757d; width: auto; margin-bottom: 15px; padding: 8px 15px; }
        .btn-secundario:hover { background: #5a6268; }
        .item-manual { display: flex; align-items: center; justify-content: space-between; margin-bottom: 6px; background: #f9f9f9; padding: 6px 10px; border-radius: 4px; }
        .item-manual label { flex: 2; font-size: 13px; font-weight: 500; }
        .item-manual input { flex: 1; max-width: 120px; }
        #mensaje { margin-top: 15px; text-align: center; font-weight: bold; }
        .alerta-discordancia { background: #fff3cd; border: 1px solid #ffeeba; color: #856404; padding: 12px; border-radius: 6px; margin-top: 10px; text-align: left; font-size: 13px; font-weight: normal; }
        .alerta-discordancia ul { margin: 6px 0 0 0; padding-left: 20px; }
        .info-lis { background: #e8f4fd; border: 1px solid #b6d4fe; color: #084298; padding: 12px; border-radius: 6px; margin-bottom: 15px; font-size: 13px; }
        .trama-box { background: #1e293b; color: #e2e8f0; padding: 10px; border-radius: 6px; font-family: monospace; font-size: 12px; white-space: pre-wrap; margin-bottom: 10px; max-height: 150px; overflow-y: auto; }
        
        table { width: 100%; border-collapse: collapse; margin-top: 10px; }
        th, td { padding: 10px; text-align: left; border-bottom: 1px solid #ddd; font-size: 13px; }
        th { background-color: #f1f1f1; color: #333; }
        .btn-ver { background: #17a2b8; color: white; padding: 6px 12px; text-decoration: none; border-radius: 3px; font-size: 12px; font-weight: bold; display: inline-block; text-align: center; }
    </style>
</head>
<body>
    <div class="box">
        <div class="status-container">
            <span class="dot" id="status-dot"></span>
            <span id="status-text">Conectando...</span>
        </div>
        
        <div class="header-top">
            <img src="/logo.png" alt="Logo" class="logo-img" onerror="this.style.display='none'">
            <div class="header-text">
                <h2>Sistema iSIA IFI-100</h2>
                <h4>{{ lab_nombre }}</h4>
            </div>
        </div>
        
        <div class="tabs">
            <div class="tab active" onclick="switchTab('ocr')">📷 Desde Foto</div>
            <div class="tab" onclick="switchTab('manual')">✍️ Ingreso Manual</div>
            <div class="tab" onclick="switchTab('equipo')">📡 Equipo (LIS)</div>
            <div class="tab" onclick="switchTab('historial')">📂 Buscar Informes</div>
        </div>

        <div id="panel-ingreso">
            <div style="background: #f0f7ff; padding: 10px; border-radius: 5px; margin-bottom: 15px;">
                <label style="font-weight: bold; font-size: 14px;">Tecnólogo Médico (Valida):</label>
                <select id="tecnologo" onchange="verificarNuevoTecnologo()">
                    <option value="">-- Seleccione el Profesional --</option>
                    {% for tm in tecnologos %}
                        <option value="{{ tm }}">{{ tm }}</option>
                    {% endfor %}
                    <option value="NUEVO">➕ Añadir Nuevo Tecnólogo...</option>
                </select>
            </div>

            <div class="grid">
                <div><label>Nombres:</label><input type="text" id="nombres"></div>
                <div><label>Apellidos:</label><input type="text" id="apellidos"></div>
                <div>
                    <label>Identificación:</label>
                    <div class="doc-group">
                        <select id="tipo_doc" onchange="cambiarTipoDoc()">
                            <option value="RUT">RUT</option>
                            <option value="PASAPORTE">Pasaporte</option>
                        </select>
                        <input type="text" id="rut" placeholder="12.345.678-K" oninput="formatearDocumento(this)" maxlength="12">
                    </div>
                </div>
                <div><label>Edad:</label><input type="number" id="edad" placeholder="Años"></div>
                <div><label>Nº Orden:</label><input type="text" id="num_examen" placeholder="Ej: 26309"></div>
                <div><label>Fecha Muestra (Opcional):</label><input type="datetime-local" id="fecha_manual"></div>
            </div>
            <hr style="margin: 20px 0; border: 0; border-top: 1px solid #eee;">
        </div>

        <div id="sec-ocr">
            <div class="grid-2">
                <div class="panel-card">
                    <span class="panel-title">1. Boleta / Panel Principal (Obligatorio)</span>
                    <label style="font-size: 13px;">Perfil del Test 1:</label>
                    <select id="select_perfil_ocr_1" style="margin-bottom: 10px; margin-top: 4px;">
                        <option value="">-- Detección Automática por Foto --</option>
                        {% for key, perf in perfiles.items() %}
                            <option value="{{ key }}">{{ key }} - {{ perf.nombre }}</option>
                        {% endfor %}
                    </select>
                    <label style="font-size: 13px;">Imagen Boleta 1:</label>
                    <input type="file" id="foto_boleta_1" accept="image/*" capture="environment" style="margin-top: 4px;">
                </div>

                <div class="panel-card-opt">
                    <span class="panel-title">2. Segundo Panel (Opcional - Consolidar)</span>
                    <label style="font-size: 13px;">Perfil del Test 2:</label>
                    <select id="select_perfil_ocr_2" style="margin-bottom: 10px; margin-top: 4px;">
                        <option value="">-- Detección Automática por Foto --</option>
                        {% for key, perf in perfiles.items() %}
                            <option value="{{ key }}">{{ key }} - {{ perf.nombre }}</option>
                        {% endfor %}
                    </select>
                    <label style="font-size: 13px;">Imagen Boleta 2:</label>
                    <input type="file" id="foto_boleta_2" accept="image/*" capture="environment" style="margin-top: 4px;">
                </div>
            </div>
            <button onclick="enviarOCR()">Generar Informe con OCR</button>
        </div>

        <div id="sec-manual" style="display:none;">
            <div class="grid-2">
                <div>
                    <label><b>1. Perfil Principal (Obligatorio):</b></label>
                    <select id="select_perfil_1" onchange="cargarFormularioPerfil(1)" style="margin-top: 5px;">
                        <option value="">-- Seleccione Perfil 1 --</option>
                        {% for key, perf in perfiles.items() %}
                            <option value="{{ key }}">{{ key }} - {{ perf.nombre }}</option>
                        {% endfor %}
                    </select>
                </div>
                <div>
                    <label><b>2. Segundo Perfil (Opcional - Consolidar):</b></label>
                    <select id="select_perfil_2" onchange="cargarFormularioPerfil(2)" style="margin-top: 5px;">
                        <option value="">-- Ninguno (Solo 1 Panel) --</option>
                        {% for key, perf in perfiles.items() %}
                            <option value="{{ key }}">{{ key }} - {{ perf.nombre }}</option>
                        {% endfor %}
                    </select>
                </div>
            </div>

            <div style="margin-top: 10px; max-height: 320px; overflow-y: auto; padding-right: 4px;">
                <div id="contenedor_alergenos_1"></div>
                <div id="contenedor_alergenos_2"></div>
            </div>
            <button onclick="enviarManual()">Generar Informe Manual</button>
        </div>

        <div id="sec-equipo" style="display:none;">
            <div class="info-lis">
                <b>Configuración de Red en el Analizador iSIA IFI-100:</b><br>
                IP del Servidor: <b>{{ ip_local }}</b> &nbsp;|&nbsp; Puerto TCP (LIS): <b>{{ puerto_equipo }}</b>
            </div>
            <button onclick="cargarTransmisiones()" class="btn-secundario">🔄 Actualizar Bandeja del Equipo</button>
            <div id="lista-transmisiones" style="max-height: 380px; overflow-y: auto;"></div>
        </div>

        <div id="sec-historial" style="display:none;">
            <button onclick="fetch('/abrir_carpeta')" class="btn-secundario">📂 Abrir Carpeta Local en Windows</button>
            <input type="text" id="buscador" placeholder="🔍 Buscar por nombre, apellido, RUT, fecha o Nº de orden..." onkeyup="filtrarHistorial()" style="margin-bottom: 10px; font-size: 15px;">
            <div style="max-height: 400px; overflow-y: auto;">
                <table>
                    <thead>
                        <tr>
                            <th>Fecha de Creación</th>
                            <th>Nombres</th>
                            <th>Apellidos</th>
                            <th>RUT / Pasaporte</th>
                            <th>Nº Orden</th>
                            <th>Acción</th>
                        </tr>
                    </thead>
                    <tbody id="tabla-informes"></tbody>
                </table>
            </div>
        </div>

        <div id="mensaje"></div>
    </div>

    <script>
        const alergenosDict = {{ alergenos | tojson }};
        const perfilesDict = {{ perfiles | tojson }};
        let informesDisponibles = [];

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

        function cambiarTipoDoc() {
            const tipo = document.getElementById('tipo_doc').value;
            const inp = document.getElementById('rut');
            inp.value = '';
            if (tipo === 'RUT') {
                inp.placeholder = '12.345.678-K';
                inp.maxLength = 12;
            } else {
                inp.placeholder = 'Ej: A12345678';
                inp.maxLength = 20;
            }
        }

        function formatearDocumento(input) {
            const tipo = document.getElementById('tipo_doc').value;
            if (tipo === 'PASAPORTE') {
                input.value = input.value.replace(/[^a-zA-Z0-9\-]/g, '').toUpperCase();
                return;
            }
            // Formato automático de RUT chileno con puntos y guión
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
            if (tipo === 'RUT') {
                return /^\d{1,2}\.\d{3}\.\d{3}-[0-9K]$/.test(doc);
            }
            return doc.trim().length >= 4;
        }

        function verificarNuevoTecnologo() {
            const select = document.getElementById('tecnologo');
            if(select.value === 'NUEVO') {
                const nuevo = prompt("Ingrese el nombre completo del nuevo Tecnólogo Médico:");
                if(nuevo && nuevo.trim() !== "") {
                    fetch('/agregar_tecnologo', {
                        method: 'POST',
                        headers: {'Content-Type': 'application/json'},
                        body: JSON.stringify({ nombre: nuevo.trim() })
                    })
                    .then(r => r.json())
                    .then(d => {
                        if(d.success) {
                            select.innerHTML = '<option value="">-- Seleccione el Profesional --</option>';
                            d.tecnologos.forEach(tm => {
                                select.innerHTML += `<option value="${tm}">${tm}</option>`;
                            });
                            select.innerHTML += '<option value="NUEVO">➕ Añadir Nuevo Tecnólogo...</option>';
                            select.value = nuevo.trim();
                        } else {
                            alert("Error al guardar: " + d.error);
                            select.value = "";
                        }
                    });
                } else {
                    select.value = "";
                }
            }
        }

        function switchTab(tab) {
            document.querySelectorAll('.tab').forEach(t => t.classList.remove('active'));
            document.getElementById('sec-ocr').style.display = 'none';
            document.getElementById('sec-manual').style.display = 'none';
            document.getElementById('sec-equipo').style.display = 'none';
            document.getElementById('sec-historial').style.display = 'none';
            document.getElementById('panel-ingreso').style.display = (tab === 'historial' || tab === 'equipo') ? 'none' : 'block';

            if(tab === 'ocr') {
                document.querySelectorAll('.tab')[0].classList.add('active');
                document.getElementById('sec-ocr').style.display = 'block';
            } else if (tab === 'manual') {
                document.querySelectorAll('.tab')[1].classList.add('active');
                document.getElementById('sec-manual').style.display = 'block';
            } else if (tab === 'equipo') {
                document.querySelectorAll('.tab')[2].classList.add('active');
                document.getElementById('sec-equipo').style.display = 'block';
                cargarTransmisiones();
            } else {
                document.querySelectorAll('.tab')[3].classList.add('active');
                document.getElementById('sec-historial').style.display = 'block';
                cargarHistorial();
            }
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

        function cargarFormularioPerfil(numPanel) {
            const select = document.getElementById(`select_perfil_${numPanel}`);
            const perfilKey = select.value;
            const div = document.getElementById(`contenedor_alergenos_${numPanel}`);
            div.innerHTML = '';
            if(!perfilKey || !perfilesDict[perfilKey]) return;

            const nombrePerfil = select.options[select.selectedIndex].text;
            div.innerHTML += `<div class="sub-header-panel">Panel ${numPanel}: ${nombrePerfil}</div>`;

            perfilesDict[perfilKey].codigos.forEach(cod => {
                const nombre = alergenosDict[cod.toLowerCase()] || cod;
                const nombreStr = Array.isArray(nombre) ? nombre.join(' / ') : nombre;
                div.innerHTML += `
                    <div class="item-manual">
                        <label>[${cod.toUpperCase()}] ${nombreStr}</label>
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
                fecha: document.getElementById('fecha_manual').value,
                tecnologo: document.getElementById('tecnologo').value
            };
        }

        function enviarOCR() {
            const pac = obtenerDatosPaciente();
            if(!pac.tecnologo) { alert("Seleccione el Tecnólogo Médico"); return; }
            if(!pac.nombres || !pac.apellidos) { alert("Complete Nombres y Apellidos"); return; }
            if(!validarDocumento(pac.rut, pac.tipo_doc)) {
                alert(pac.tipo_doc === 'RUT' ? "Ingrese un RUT válido con puntos y guión (Ej: 12.345.678-K)" : "Ingrese un número de Pasaporte válido");
                return;
            }
            
            const fileInput1 = document.getElementById('foto_boleta_1');
            if(!fileInput1.files[0]) { alert("Seleccione al menos la imagen de la Boleta 1"); return; }

            const formData = new FormData();
            formData.append('imagen_1', fileInput1.files[0]);
            formData.append('perfil_manual_1', document.getElementById('select_perfil_ocr_1').value);

            const fileInput2 = document.getElementById('foto_boleta_2');
            if(fileInput2.files[0]) {
                formData.append('imagen_2', fileInput2.files[0]);
                formData.append('perfil_manual_2', document.getElementById('select_perfil_ocr_2').value);
            }

            Object.keys(pac).forEach(k => formData.append(k, pac[k]));

            document.getElementById('mensaje').innerHTML = "<span style='color:blue;'>Procesando OCR... ⏳</span>";
            fetch('/procesar_ocr', { method: 'POST', body: formData })
            .then(r => r.json())
            .then(d => mostrarResultado(d));
        }

        function enviarManual() {
            const pac = obtenerDatosPaciente();
            if(!pac.tecnologo) { alert("Seleccione el Tecnólogo Médico"); return; }
            if(!pac.nombres || !pac.apellidos) { alert("Complete Nombres y Apellidos"); return; }
            if(!validarDocumento(pac.rut, pac.tipo_doc)) {
                alert(pac.tipo_doc === 'RUT' ? "Ingrese un RUT válido con puntos y guión (Ej: 12.345.678-K)" : "Ingrese un número de Pasaporte válido");
                return;
            }
            
            const combo1 = document.getElementById('select_perfil_1');
            if(combo1.value === "") { alert("Seleccione al menos el Perfil Principal (1)"); return; }

            const resultados = [];
            const nombresPerfiles = [];

            Array.from(document.querySelectorAll('.val-manual-1')).forEach(inp => {
                resultados.push({ codigo: inp.dataset.cod, valor: inp.value });
            });
            nombresPerfiles.push(combo1.options[combo1.selectedIndex].text);

            const combo2 = document.getElementById('select_perfil_2');
            if(combo2.value !== "") {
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
                body: JSON.stringify({ paciente: pac, resultados: resultados })
            })
            .then(r => r.json())
            .then(d => mostrarResultado(d));
        }

        function mostrarResultado(d) {
            const msgDiv = document.getElementById('mensaje');
            if(d.success) {
                let html = `<span style='color:green;'>✅ Informe Creado: ${d.archivo}</span>`;
                if(d.avisos && d.avisos.length > 0) {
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
            tbody.innerHTML = archivos.map(f => {
                if(f.valido) {
                    return `<tr>
                        <td>${f.fecha}</td>
                        <td>${f.nombres}</td>
                        <td>${f.apellidos}</td>
                        <td>${f.rut}</td>
                        <td>${f.orden}</td>
                        <td><a href="/ver_informe/${f.archivo}" target="_blank" class="btn-ver">Abrir PDF</a></td>
                    </tr>`;
                } else {
                    return `<tr><td colspan="5">${f.archivo}</td><td><a href="/ver_informe/${f.archivo}" target="_blank" class="btn-ver">Abrir PDF</a></td></tr>`;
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
    </script>
</body>
</html>
"""

@app.route('/')
def index():
    alergenos = cargar_json('alergenos.json')
    perfiles = cargar_json('perfiles.json')
    tecnologos = cargar_json('tecnologos.json')
    if not isinstance(tecnologos, list):
        tecnologos = []
    tecnologos.sort()
    return render_template_string(
        HTML_PAGE,
        alergenos=alergenos,
        perfiles=perfiles,
        tecnologos=tecnologos,
        lab_nombre=LAB_NOMBRE,
        ip_local=obtener_ip_local(),
        puerto_equipo=PUERTO_EQUIPO
    )

@app.route('/logo.png')
def serve_logo():
    ruta_logo = os.path.join(APP_DIR, 'logo.png')
    if os.path.exists(ruta_logo):
        return send_from_directory(APP_DIR, 'logo.png')
    return "", 404

@app.route('/agregar_tecnologo', methods=['POST'])
def agregar_tecnologo():
    try:
        data = request.get_json()
        nuevo = data.get('nombre', '').strip()
        if not nuevo:
            return jsonify({'success': False, 'error': 'Nombre vacío'})
        
        tecnologos = cargar_json('tecnologos.json')
        if not isinstance(tecnologos, list):
            tecnologos = []
            
        if nuevo not in tecnologos:
            tecnologos.append(nuevo)
            tecnologos.sort()
            ruta_tec = os.path.join(RUTA_DOCS, 'tecnologos.json')
            with open(ruta_tec, 'w', encoding='utf-8') as f:
                json.dump(tecnologos, f, ensure_ascii=False, indent=4)
                
        return jsonify({'success': True, 'tecnologos': tecnologos})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})

@app.route('/ping')
def ping():
    return jsonify({"status": "ok"})

@app.route('/api/transmisiones')
def api_transmisiones():
    return jsonify(transmisiones_recibidas)

@app.route('/abrir_carpeta')
def abrir_carpeta():
    try:
        os.startfile(app.config['REPORTS_FOLDER'])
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
            partes = f.replace('.pdf', '').split('__')
            
            if len(partes) == 5:
                lista_info.append({
                    "valido": True,
                    "archivo": f,
                    "fecha": fecha_hora,
                    "nombres": partes[1].replace('-', ' '),
                    "apellidos": partes[2].replace('-', ' '),
                    "rut": partes[3],
                    "orden": partes[4]
                })
            else:
                lista_info.append({"valido": False, "archivo": f})
        return jsonify(lista_info)
    except:
        return jsonify([])

@app.route('/ver_informe/<nombre_archivo>')
def ver_informe(nombre_archivo):
    return send_from_directory(app.config['REPORTS_FOLDER'], nombre_archivo)

@app.route('/procesar_ocr', methods=['POST'])
def procesar_ocr():
    try:
        dict_alergenos = cargar_json('alergenos.json')
        perfiles_dict = cargar_json('perfiles.json')
        nombres = request.form.get('nombres', 'Sin Nombre')
        apellidos = request.form.get('apellidos', 'Sin Apellido')
        rut = request.form.get('rut', 'Sin RUT')
        tipo_doc = request.form.get('tipo_doc', 'RUT')
        edad = request.form.get('edad', 'S/I')
        num_examen = request.form.get('num_examen', 'S/N')
        fecha_manual = request.form.get('fecha')
        tecnologo = request.form.get('tecnologo', 'No especificado')
        
        resultados_totales = []
        nombres_perfiles = []
        
        file1 = request.files.get('imagen_1')
        perfil_manual_1 = request.form.get('perfil_manual_1')
        res1, fecha_ocr1, perf1 = extraer_desde_archivo(file1, dict_alergenos, perfiles_dict, perfil_manual_1)
        resultados_totales.extend(res1)
        
        titulo1 = perf1 if perf1 else "Panel 1"
        if perf1 and perf1 in perfiles_dict:
            titulo1 = f"{perf1} - {perfiles_dict[perf1]['nombre']}"
        nombres_perfiles.append(titulo1)

        file2 = request.files.get('imagen_2')
        if file2 and file2.filename != '':
            perfil_manual_2 = request.form.get('perfil_manual_2')
            res2, _, perf2 = extraer_desde_archivo(file2, dict_alergenos, perfiles_dict, perfil_manual_2)
            resultados_totales.extend(res2)
            titulo2 = perf2 if perf2 else "Panel 2"
            if perf2 and perf2 in perfiles_dict:
                titulo2 = f"{perf2} - {perfiles_dict[perf2]['nombre']}"
            nombres_perfiles.append(titulo2)

        resultados_finales, avisos = consolidar_resultados(resultados_totales)
        fecha_final = fecha_manual if fecha_manual else fecha_ocr1
        perfil_str = " + ".join(nombres_perfiles)
        
        pdf_nom = crear_pdf(nombres, apellidos, rut, tipo_doc, edad, num_examen, fecha_final, resultados_finales, tecnologo, perfil_str)
        return jsonify({'success': True, 'archivo': pdf_nom, 'avisos': avisos})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})

@app.route('/procesar_manual', methods=['POST'])
def procesar_manual():
    try:
        dict_alergenos = cargar_json('alergenos.json')
        data = request.get_json()
        pac = data['paciente']
        fecha_final = pac['fecha'] if pac['fecha'] else datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        tecnologo = pac.get('tecnologo', 'No especificado')
        tipo_doc = pac.get('tipo_doc', 'RUT')
        perfil_str = pac.get('perfil_nombre', 'Ingreso Manual')
        
        resultados_totales = []
        for item in data.get('resultados', []):
            cod = item['codigo'].lower()
            val = item['valor'].strip()
            val_fmt = val if val.startswith('<') or 'IU' in val else f"{val} IU/mL"
            nivel = calcular_nivel_alergia(val)
            info_alergeno = dict_alergenos.get(cod, f"Código {cod.upper()}")
            
            if isinstance(info_alergeno, list):
                for sub_item in info_alergeno:
                    resultados_totales.append({'codigo': cod.upper(), 'nombre': sub_item, 'resultado': val_fmt, 'nivel': nivel})
            else:
                resultados_totales.append({'codigo': cod.upper(), 'nombre': info_alergeno, 'resultado': val_fmt, 'nivel': nivel})
                
        resultados_finales, avisos = consolidar_resultados(resultados_totales)
        pdf_nom = crear_pdf(pac['nombres'], pac['apellidos'], pac['rut'], tipo_doc, pac['edad'], pac['num_examen'], fecha_final, resultados_finales, tecnologo, perfil_str)
        return jsonify({'success': True, 'archivo': pdf_nom, 'avisos': avisos})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})

def iniciar_servidor():
    app.run(host='0.0.0.0', port=PUERTO_WEB)

if __name__ == '__main__':
    hilo_web = threading.Thread(target=iniciar_servidor, daemon=True)
    hilo_web.start()

    hilo_equipo = threading.Thread(target=iniciar_receptor_equipo, daemon=True)
    hilo_equipo.start()
    
    webview.create_window(f'Sistema iSIA - {LAB_NOMBRE}', f'http://127.0.0.1:{PUERTO_WEB}', width=1100, height=850)
    webview.start()