import scapy.all as scapy  # importa la librería scapy para manipular y capturar paquetes de red
import customtkinter as ctk  # importa customtkinter para crear la interfaz gráfica moderna
import threading  # importa el módulo threading para ejecutar tareas en hilos y no bloquear la interfaz
import time  # importa el módulo time para operaciones relacionadas con tiempo

# CONFIGURACIÓN DE COLORES Y APARIENCIA
PINK_PASTEL = "#FFB6C1"  # define el color rosa pastel para acentos en la interfaz
PURPLE_NEON = "#B030D0"  # define el color púrpura neón para botones principales
TEXT_CYAN = "#FFFFFF"  # define el color blanco para el texto en los cuadros de salida
DARK_BG = "#1F2124"  # define el color de fondo oscuro para los cuadros de texto
ACCENT_HOVER = "#CC8899"  # define el color usado cuando un elemento está en estado hover
MAX_LINES = 500  # define el número máximo de líneas permitidas en el log antes de recortar

ctk.set_appearance_mode("Dark")  # establece la apariencia global de la gui en modo oscuro
ctk.set_default_color_theme("blue")  # establece un tema de color por defecto (puede ser sobrescrito)

class SnifferApp(ctk.CTk):  # define la clase principal de la aplicación heredando de ctk.CTk
    def __init__(self):  # constructor de la clase snifferapp
        super().__init__()  # inicializa la clase base de la ventana

        self.title("Sniffer")  # asigna el título de la ventana principal
        self.geometry("1200x700")  # establece el tamaño inicial de la ventana

        # variables de estado
        self.sniff_thread = None  # contendrá la referencia al hilo que ejecuta el sniffing
        self.is_sniffing = False  # bandera que indica si actualmente se está capturando
        self.selected_iface = None  # almacenará la interfaz seleccionada por el usuario
        self.interfaces = scapy.get_if_list()  # obtiene la lista de interfaces disponibles en el sistema

        # configuración de grids principal
        self.grid_columnconfigure(0, weight=1)  # configura la columna 0 para que se expanda
        self.grid_rowconfigure(0, weight=1)  # configura la fila 0 para que se expanda (resultados)
        self.grid_rowconfigure(1, weight=0)  # configura la fila 1 sin expansión (controles)

        # MARCO PARA RESULTADOS (Dividido en 2 columnas)
        self.result_frame = ctk.CTkFrame(self)  # crea un frame para contener los visores de salida
        self.result_frame.grid(row=0, column=0, padx=20, pady=(20, 10), sticky="nsew")  # posiciona el frame en el grid

        # Configuración del grid dentro del marco de resultados
        self.result_frame.grid_columnconfigure((0, 1), weight=1)  # configura dos columnas con igual peso
        self.result_frame.grid_rowconfigure(0, weight=0)  # fila para etiquetas de título sin expansión
        self.result_frame.grid_rowconfigure(1, weight=1)  # fila para cuadros de texto que sí se expande

        # Función auxiliar para crear cuadros de texto con estilos consistentes
        def _create_textbox(parent, initial_text):  # función local para crear textbox estilizados
            tb = ctk.CTkTextbox(  # instancia un textbox personalizado
                parent,  # padre del widget textbox
                wrap="word",  # hace que el texto se ajuste por palabras
                font=("consolas", 12),  # define la fuente tipo consola para legibilidad
                fg_color=DARK_BG,  # color de fondo del textbox
                text_color=TEXT_CYAN,  # color del texto dentro del textbox
                scrollbar_button_color=PURPLE_NEON,  # color de los botones de la barra de desplazamiento
                scrollbar_button_hover_color=ACCENT_HOVER,  # color de hover para los botones del scrollbar
            )
            tb.insert("end", initial_text)  # inserta el texto inicial pasado como argumento
            return tb  # devuelve la instancia del textbox

        # VISOR IZQUIERDO: Capas 2/3 (Físico/Red)
        self.l2_l3_label = ctk.CTkLabel(  # etiqueta superior para el visor izquierdo
            self.result_frame,  # padre: frame de resultados
            text="CAPAS FISICA Y RED: Trama (Ethernet) y Datagrama (IP/IPv6)",  # texto descriptivo de la etiqueta
            text_color=PINK_PASTEL,  # color del texto de la etiqueta
            font=("consolas", 14, "bold"),  # fuente y estilo de la etiqueta
        )
        self.l2_l3_label.grid(row=0, column=0, pady=(10, 0), sticky="sw", padx=10)  # posiciona la etiqueta en la grid

        self.l2_l3_output = _create_textbox(self.result_frame, "selecciona una interfaz e inicia el sniffer (•̀ᴗ•́) \n")  # crea el textbox izquierdo con texto inicial
        self.l2_l3_output.grid(row=1, column=0, sticky="nsew", padx=(10, 5), pady=(5, 10))  # posiciona el textbox izquierdo

        # VISOR DERECHO: Capa 4 (Transporte)
        self.l4_label = ctk.CTkLabel(  # etiqueta superior para el visor derecho
            self.result_frame,  # padre: frame de resultados
            text="CAPA TRANSPORTE: Segmento (TCP), Datagrama (UDP) e ICMP",  # texto descriptivo de la etiqueta derecha
            text_color=PINK_PASTEL,  # color del texto de la etiqueta
            font=("consolas", 14, "bold"),  # fuente y estilo de la etiqueta
        )
        self.l4_label.grid(row=0, column=1, pady=(10, 0), sticky="sw", padx=10)  # posiciona la etiqueta derecha en la grid

        self.l4_output = _create_textbox(self.result_frame, "selecciona una interfaz e inicia el sniffer (•̀ᴗ•́)\n")  # crea el textbox derecho con texto inicial
        self.l4_output.grid(row=1, column=1, sticky="nsew", padx=(5, 10), pady=(5, 10))  # posiciona el textbox derecho

        # MARCO PARA LOS CONTROLES
        self.control_frame = ctk.CTkFrame(self)  # crea un frame para los controles (dropdown y botones)
        self.control_frame.grid(row=1, column=0, padx=20, pady=(0, 20), sticky="ew")  # posiciona el frame de controles
        self.control_frame.columnconfigure(2, weight=1)  # configura una columna expandible dentro del frame de controles

        # dropdown de interfaces
        self.iface_label = ctk.CTkLabel(self.control_frame, text="interfaz", text_color=PINK_PASTEL)  # etiqueta para el dropdown de interfaces
        self.iface_label.grid(row=0, column=0, padx=10, pady=10)  # posiciona la etiqueta en el grid de controles

        self.iface_var = ctk.StringVar(value=self.interfaces[0] if self.interfaces else "no hay interfaces")  # variable tkinter que almacena la interfaz seleccionada
        self.iface_menu = ctk.CTkOptionMenu(  # crea el menú desplegable de interfaces
            self.control_frame,  # padre: frame de controles
            values=self.interfaces,  # opciones del menú: lista de interfaces obtenida por scapy
            variable=self.iface_var,  # variable asociada al menú para leer la selección
            fg_color=PINK_PASTEL,  # color de fondo del botón del menú
            button_color=ACCENT_HOVER,  # color del botón del menú
            text_color="#000000",  # color del texto dentro del menú
        )
        self.iface_menu.grid(row=0, column=1, padx=10, pady=10)  # posiciona el menu desplegable en el grid

        # botón de inicio/parada
        self.start_button = ctk.CTkButton(  # crea el botón principal para iniciar/detener el sniffing
            self.control_frame,  # padre: frame de controles
            text="iniciar",  # texto inicial del botón
            command=self.toggle_sniffing,  # función que se ejecuta al pulsar el botón
            fg_color=PURPLE_NEON,  # color de fondo del botón
            hover_color=PINK_PASTEL,  # color cuando se pasa el cursor por encima
            text_color="#FFFFFF",  # color del texto del botón
        )
        self.start_button.grid(row=0, column=3, padx=10, pady=10)  # posiciona el botón en el grid de controles

    # LÓGICA DE SNIFFING Y PROCESAMIENTO DE PAQUETES
    def sniffed_packet(self, packet):  # callback que se llama por cada paquete capturado
        l2_l3_output_text = ""  # variable temporal para almacenar texto que irá al visor de capas 2/3
        l4_output_text = ""  # variable temporal para almacenar texto que irá al visor de capa 4

        # análisis del frame (capa 2: ethernet)
        if packet.haslayer(scapy.Ether):  # comprueba si el paquete contiene una capa ethernet
            ether_layer = packet[scapy.Ether]  # extrae la capa ethernet del paquete
            l2_l3_output_text += "\n[trama - ethernet]\n"  # añade un encabezado para la sección ethernet
            l2_l3_output_text += f"  ☆mac origen (source): {ether_layer.src}\n"  # añade la mac origen al texto temporal
            l2_l3_output_text += f"  ☆mac destino (destination): {ether_layer.dst}\n"  # añade la mac destino al texto temporal
            l2_l3_output_text += f"  ☆tipo (next protocol): {hex(ether_layer.type)}\n"  # añade el tipo ethertype en hexadecimal

        # --- ANÁLISIS DEL DATAGRAMA (capa 3: ip) ---
        # 1. IPv4
        if packet.haslayer(scapy.IP):  # comprueba si el paquete contiene una capa ip (ipv4)
            ip_layer = packet[scapy.IP]  # extrae la capa ip del paquete
            l2_l3_output_text += "[datagrama - ipv4]\n"  # añade un encabezado ipv4
            l2_l3_output_text += f"  ☆versión de ip: {ip_layer.version}\n"  # añade la versión ip al texto
            l2_l3_output_text += f"  ☆longitud encabezado (ihl): {ip_layer.ihl * 4} bytes\n"  # calcula y muestra la longitud del encabezado ip
            l2_l3_output_text += f"  ☆longitud total (total length): {ip_layer.len} bytes\n"  # añade la longitud total del datagrama
            l2_l3_output_text += f"  ☆time to live (ttl): {ip_layer.ttl}\n"  # añade el ttl al texto
            l2_l3_output_text += f"  ☆protocolo superior: {ip_layer.proto}\n"  # añade el protocolo de la capa superior
            l2_l3_output_text += f"  ☆ip origen (source ip): {ip_layer.src}\n"  # añade la ip origen
            l2_l3_output_text += f"  ☆ip destino (destination ip): {ip_layer.dst}\n"  # añade la ip destino

        # 2. IPv6
        elif packet.haslayer(scapy.IPv6):  # si no es ipv4, comprueba si es ipv6
            ipv6_layer = packet[scapy.IPv6]  # extrae la capa ipv6 del paquete
            l2_l3_output_text += "[datagrama - ipv6]\n"  # añade un encabezado ipv6
            l2_l3_output_text += f"  ☆versión de ip: 6\n"  # indica la versión ipv6 (constante 6)
            l2_l3_output_text += f"  ☆clase de tráfico: {ipv6_layer.tc}\n"  # añade el campo de clase de tráfico
            l2_l3_output_text += f"  ☆etiqueta de flujo (flow label): {ipv6_layer.fl}\n"  # añade la etiqueta de flujo
            l2_l3_output_text += f"  ☆longitud de carga útil: {ipv6_layer.plen} bytes\n"  # añade la longitud de la carga útil
            l2_l3_output_text += f"  ☆siguiente encabezado: {ipv6_layer.nh}\n"  # añade el next header
            l2_l3_output_text += f"  ☆límite de salto (hop limit): {ipv6_layer.hlim}\n"  # añade el hop limit
            l2_l3_output_text += f"  ☆ip origen (source ip): {ipv6_layer.src}\n"  # añade la ip origen ipv6
            l2_l3_output_text += f"  ☆ip destino (destination ip): {ipv6_layer.dst}\n"  # añade la ip destino ipv6

        # --- ANÁLISIS DE LA CAPA 4 (Transporte) o superior ---
        if packet.haslayer(scapy.TCP):  # comprueba si el paquete tiene una capa tcp
            tcp_layer = packet[scapy.TCP]  # extrae la capa tcp
            l4_output_text += "\n[segmento - tcp]\n"  # añade encabezado para tcp
            l4_output_text += f"  ☆puerto origen: {tcp_layer.sport}\n"  # añade el puerto origen tcp
            l4_output_text += f"  ☆puerto destino: {tcp_layer.dport}\n"  # añade el puerto destino tcp
            l4_output_text += f"  ☆número de secuencia (seq): {tcp_layer.seq}\n"  # añade el número de secuencia
            l4_output_text += f"  ☆flags (banderas): {tcp_layer.flags}\n"  # añade las flags tcp
            l4_output_text += f"  ☆checksum: {hex(tcp_layer.chksum)}\n"  # añade el checksum tcp en hexadecimal

        elif packet.haslayer(scapy.UDP):  # si no es tcp, comprueba si es udp
            udp_layer = packet[scapy.UDP]  # extrae la capa udp
            l4_output_text += "\n[datagrama - udp]\n"  # añade encabezado para udp
            l4_output_text += f"  ☆puerto origen: {udp_layer.sport}\n"  # añade el puerto origen udp
            l4_output_text += f"  ☆puerto destino: {udp_layer.dport}\n"  # añade el puerto destino udp
            l4_output_text += f"  ☆longitud (len): {udp_layer.len}\n"  # añade la longitud del datagrama udp
            l4_output_text += f"  ☆checksum: {hex(udp_layer.chksum)}\n"  # añade el checksum udp en hexadecimal

        elif packet.haslayer(scapy.ICMP):  # si no es tcp/udp, comprueba icmp
            icmp_layer = packet[scapy.ICMP]  # extrae la capa icmp
            l4_output_text += "\n[capa 3/4: icmp]\n"  # añade encabezado para icmp
            l4_output_text += f"  ☆tipo: {icmp_layer.type} ({(icmp_layer.type, icmp_layer.code)})\n"  # añade tipo y código icmp
            l4_output_text += f"  ☆checksum: {hex(icmp_layer.chksum)}\n"  # añade el checksum icmp en hexadecimal

        # Añade separadores
        if l4_output_text.strip():  # si hay texto en l4_output_text
            l4_output_text += "-" * 25 + "\n"  # añade una línea separadora de 25 guiones

        if l2_l3_output_text.strip():  # si hay texto en l2_l3_output_text
            l2_l3_output_text += "-" * 25 + "\n"  # añade una línea separadora de 25 guiones

        # actualiza los cuadros de texto de forma segura desde el hilo
        self.l2_l3_output.after(0, self.update_outputs, l2_l3_output_text, l4_output_text)  # usa .after para llamar a update_outputs desde el hilo principal

    # Lógica de optimización del log
    def _check_and_trim_log(self, textbox):  # método que recorta el log si supera el máximo de líneas
        """Borra las primeras 100 líneas si el log excede MAX_LINES (500)."""  # docstring que explica la función de recorte
        # Comprueba si el widget tiene contenido
        if textbox.index("end-1c") != "1.0":  # si el índice final no es el inicial (hay contenido)
            # Obtiene el número de línea actual
            current_line = int(textbox.index("end-1c").split(".")[0])  # calcula la línea final actual como entero

            if current_line > MAX_LINES:  # si el número de líneas supera el máximo permitido
                # Borra las primeras 100 líneas
                textbox.delete("1.0", "100.0")  # elimina las primeras 100 líneas del textbox
                textbox.insert("end", "\n[OPTIMIZACIÓN: log truncado]\n")  # inserta un aviso indicando que se truncó el log

    def update_outputs(self, l2_l3_text, l4_text):  # método que actualiza ambos visores con texto nuevo
        # Actualiza el visor de Capas 2/3
        if l2_l3_text.strip():  # si el texto de l2/l3 no está vacío
            self._check_and_trim_log(self.l2_l3_output)  # verifica y recorta el log si hace falta
            self.l2_l3_output.insert("end", l2_l3_text)  # inserta el texto en el textbox izquierdo
            self.l2_l3_output.see("end")  # mueve la vista al final para mostrar lo último

        # Actualiza el visor de Capa 4
        if l4_text.strip():  # si el texto de capa 4 no está vacío
            self._check_and_trim_log(self.l4_output)  # verifica y recorta el log si hace falta
            self.l4_output.insert("end", l4_text)  # inserta el texto en el textbox derecho
            self.l4_output.see("end")  # mueve la vista al final para mostrar lo último

    # HILOS PARA SNIFFING SIN BLOQUEAR LA GUI
    def start_sniffing_thread(self):  # método para iniciar la captura en un hilo separado
        self.selected_iface = self.iface_var.get()  # obtiene la interfaz seleccionada del menú
        self.is_sniffing = True  # activa la bandera de sniffing

        # Borra el contenido de AMBOS visores
        self.l2_l3_output.delete("1.0", "end")  # limpia el textbox izquierdo
        self.l4_output.delete("1.0", "end")  # limpia el textbox derecho

        self.l2_l3_output.insert("end", f"¡capturando en: {self.selected_iface}! (ﾉ◕ヮ◕)ﾉ*:･ﾟ✧\n")  # muestra un mensaje inicial indicando la interfaz

        # función que se ejecuta en el hilo (usa la función de scapy)
        def run_sniff():  # función interna que ejecuta scapy.sniff
            # stop_filter usa la bandera self.is_sniffing para detenerse
            scapy.sniff(
                iface=self.selected_iface,  # interfaz donde se capturarán los paquetes
                store=False,  # no almacenar paquetes en memoria (evita consumo excesivo)
                prn=self.sniffed_packet,  # función callback para procesar cada paquete capturado
                stop_filter=lambda x: not self.is_sniffing,  # detiene la captura cuando la bandera is_sniffing es false
            )

        self.sniff_thread = threading.Thread(target=run_sniff, daemon=True)  # crea un hilo daemon que ejecuta run_sniff
        self.sniff_thread.start()  # inicia el hilo de sniffing

    def stop_sniffing(self):  # método para detener la captura
        if self.is_sniffing:  # solo actúa si el sniffer está activo
            self.is_sniffing = False  # desactiva la bandera para que stop_filter detenga la captura
            self.l2_l3_output.insert("end", "\n deteniendo sniffer(´-ω-`) ...\n")  # inserta un mensaje indicando que se detiene

    def toggle_sniffing(self):  # método que alterna entre iniciar y detener el sniffing
        if self.is_sniffing:  # si actualmente está capturando
            self.stop_sniffing()  # llama al método para detener
            self.start_button.configure(text="iniciar", fg_color=PURPLE_NEON, hover_color=PINK_PASTEL)  # actualiza el texto y colores del botón
        else:
            self.start_sniffing_thread()  # inicia la captura en hilo si estaba detenido
            self.start_button.configure(text="detener", fg_color="#FF0000", hover_color="#CC0000")  # actualiza el texto y colores del botón para estado detener

# EJECUCION EN EL MAIN
if __name__ == "__main__":  # comprueba si el script se ejecuta directamente (no importado como módulo)
    app = SnifferApp()  # crea una instancia de la aplicación

    # función de limpieza al cerrar la ventana
    def on_closing():  # define la función que se ejecuta al cerrar la ventana
        app.stop_sniffing()  # asegura que el sniffer se detenga antes de cerrar
        app.destroy()  # destruye la ventana y limpia recursos

    app.protocol("WM_DELETE_WINDOW", on_closing)  # asocia el evento de cerrar ventana con la función de limpieza
    app.mainloop()  # inicia el bucle principal de la interfaz gráfica
