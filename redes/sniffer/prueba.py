import scapy.all as scapy  # importa la librería scapy para la manipulación y captura de paquetes, asignándole el alias 'scapy'.
import customtkinter as ctk  # importa la librería customtkinter para la creación de la interfaz gráfica moderna, asignándole el alias 'ctk'.
import threading  # importa el módulo threading para ejecutar la captura de paquetes en un hilo separado (no bloquear la gui).
import time  # importa el módulo time

# CONFIGURACIÓN DE COLORES Y APARIENCIA
PINK_PASTEL = "#FFB6C1"  # define el color rosa pastel para botones y acentos.
PURPLE_NEON = "#B030D0"  # define el color púrpura neón para el botón principal.
TEXT_CYAN = "#FFFFFF"  # define el color blanco como texto (simulando cian/neón).
DARK_BG = "#1F2124"  # define el color de fondo oscuro para la consola.
ACCENT_HOVER = "#CC8899"  # define el color rosa oscuro para el efecto hover.
MAX_LINES = 500  # define el límite máximo de líneas antes de truncar el log.

ctk.set_appearance_mode("Dark")  # establece el modo de apariencia por defecto a 'dark'.
ctk.set_default_color_theme("blue")  # establece el tema de color por defecto (aunque será sobrescrito por colores personalizados).


class SnifferApp(ctk.CTk):  # define la clase principal de la aplicación gui, heredando de ctk.CTk (la ventana principal).
    def __init__(self):
        super().__init__()

        self.title("Sniffer")
        self.geometry("1200x700")

        # variables de estado
        self.sniff_thread = None
        self.is_sniffing = False
        self.selected_iface = None
        self.interfaces = scapy.get_if_list()

        # configuración de grids principal
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(0, weight=1)  # Fila superior (resultados)
        self.grid_rowconfigure(1, weight=0)  # Fila inferior (controles)

        # MARCO PARA RESULTADOS (Dividido en 2 columnas)
        self.result_frame = ctk.CTkFrame(self)
        self.result_frame.grid(row=0, column=0, padx=20, pady=(20, 10), sticky="nsew")

        # Configuración del grid dentro del marco de resultados
        self.result_frame.grid_columnconfigure((0, 1), weight=1)  # Dos columnas iguales
        self.result_frame.grid_rowconfigure(0, weight=0)  # Fila para etiquetas de título
        self.result_frame.grid_rowconfigure(1, weight=1)  # Fila para cuadros de texto (se expande)

        # Función auxiliar para crear cuadros de texto con estilos consistentes
        def _create_textbox(parent, initial_text):
            tb = ctk.CTkTextbox(
                parent,
                wrap="word",
                font=("consolas", 12),
                fg_color=DARK_BG,
                text_color=TEXT_CYAN,
                scrollbar_button_color=PURPLE_NEON,
                scrollbar_button_hover_color=ACCENT_HOVER,
            )
            tb.insert("end", initial_text)
            return tb

        # VISOR IZQUIERDO: Capas 2/3 (Físico/Red)
        self.l2_l3_label = ctk.CTkLabel(
            self.result_frame,
            text="CAPAS FISICA Y RED: Trama (Ethernet) y Datagrama (IP/IPv6)",
            text_color=PINK_PASTEL,
            font=("consolas", 14, "bold"),
        )
        self.l2_l3_label.grid(row=0, column=0, pady=(10, 0), sticky="sw", padx=10)

        self.l2_l3_output = _create_textbox(self.result_frame, "selecciona una interfaz e inicia el sniffer (•̀ᴗ•́) \n")
        self.l2_l3_output.grid(row=1, column=0, sticky="nsew", padx=(10, 5), pady=(5, 10))

        # VISOR DERECHO: Capa 4 (Transporte)
        self.l4_label = ctk.CTkLabel(
            self.result_frame,
            text="CAPA TRANSPORTE: Segmento (TCP), Datagrama (UDP) e ICMP",
            text_color=PINK_PASTEL,
            font=("consolas", 14, "bold"),
        )
        self.l4_label.grid(row=0, column=1, pady=(10, 0), sticky="sw", padx=10)

        self.l4_output = _create_textbox(self.result_frame, "selecciona una interfaz e inicia el sniffer (•̀ᴗ•́)\n")
        self.l4_output.grid(row=1, column=1, sticky="nsew", padx=(5, 10), pady=(5, 10))

        # MARCO PARA LOS CONTROLES
        self.control_frame = ctk.CTkFrame(self)
        self.control_frame.grid(row=1, column=0, padx=20, pady=(0, 20), sticky="ew")
        self.control_frame.columnconfigure(2, weight=1)

        # dropdown de interfaces
        self.iface_label = ctk.CTkLabel(self.control_frame, text="interfaz", text_color=PINK_PASTEL)
        self.iface_label.grid(row=0, column=0, padx=10, pady=10)

        self.iface_var = ctk.StringVar(value=self.interfaces[0] if self.interfaces else "no hay interfaces")
        self.iface_menu = ctk.CTkOptionMenu(
            self.control_frame,
            values=self.interfaces,
            variable=self.iface_var,
            fg_color=PINK_PASTEL,
            button_color=ACCENT_HOVER,
            text_color="#000000",
        )
        self.iface_menu.grid(row=0, column=1, padx=10, pady=10)

        # botón de inicio/parada
        self.start_button = ctk.CTkButton(
            self.control_frame,
            text="iniciar",
            command=self.toggle_sniffing,
            fg_color=PURPLE_NEON,
            hover_color=PINK_PASTEL,
            text_color="#FFFFFF",
        )
        self.start_button.grid(row=0, column=3, padx=10, pady=10)

    # LÓGICA DE SNIFFING Y PROCESAMIENTO DE PAQUETES
    def sniffed_packet(self, packet):
        l2_l3_output_text = ""  # Texto para el visor de Capas 2/3
        l4_output_text = ""  # Texto para el visor de Capa 4

        # análisis del frame (capa 2: ethernet)
        if packet.haslayer(scapy.Ether):
            ether_layer = packet[scapy.Ether]
            l2_l3_output_text += "\n[trama - ethernet]\n"
            l2_l3_output_text += f"  ☆mac origen (source): {ether_layer.src}\n"
            l2_l3_output_text += f"  ☆mac destino (destination): {ether_layer.dst}\n"
            l2_l3_output_text += f"  ☆tipo (next protocol): {hex(ether_layer.type)}\n"

        # --- ANÁLISIS DEL DATAGRAMA (capa 3: ip) ---
        # 1. IPv4
        if packet.haslayer(scapy.IP):
            ip_layer = packet[scapy.IP]
            l2_l3_output_text += "[datagrama - ipv4]\n"
            l2_l3_output_text += f"  ☆versión de ip: {ip_layer.version}\n"
            l2_l3_output_text += f"  ☆longitud encabezado (ihl): {ip_layer.ihl * 4} bytes\n"
            l2_l3_output_text += f"  ☆longitud total (total length): {ip_layer.len} bytes\n"
            l2_l3_output_text += f"  ☆time to live (ttl): {ip_layer.ttl}\n"
            l2_l3_output_text += f"  ☆protocolo superior: {ip_layer.proto}\n"
            l2_l3_output_text += f"  ☆ip origen (source ip): {ip_layer.src}\n"
            l2_l3_output_text += f"  ☆ip destino (destination ip): {ip_layer.dst}\n"

        # 2. IPv6
        elif packet.haslayer(scapy.IPv6):
            ipv6_layer = packet[scapy.IPv6]
            l2_l3_output_text += "[datagrama - ipv6]\n"
            l2_l3_output_text += f"  ☆versión de ip: 6\n"
            l2_l3_output_text += f"  ☆clase de tráfico: {ipv6_layer.tc}\n"
            l2_l3_output_text += f"  ☆etiqueta de flujo (flow label): {ipv6_layer.fl}\n"
            l2_l3_output_text += f"  ☆longitud de carga útil: {ipv6_layer.plen} bytes\n"
            l2_l3_output_text += f"  ☆siguiente encabezado: {ipv6_layer.nh}\n"
            l2_l3_output_text += f"  ☆límite de salto (hop limit): {ipv6_layer.hlim}\n"
            l2_l3_output_text += f"  ☆ip origen (source ip): {ipv6_layer.src}\n"
            l2_l3_output_text += f"  ☆ip destino (destination ip): {ipv6_layer.dst}\n"

        # --- ANÁLISIS DE LA CAPA 4 (Transporte) o superior ---
        if packet.haslayer(scapy.TCP):
            tcp_layer = packet[scapy.TCP]
            l4_output_text += "\n[segmento - tcp]\n"
            l4_output_text += f"  ☆puerto origen: {tcp_layer.sport}\n"
            l4_output_text += f"  ☆puerto destino: {tcp_layer.dport}\n"
            l4_output_text += f"  ☆número de secuencia (seq): {tcp_layer.seq}\n"
            l4_output_text += f"  ☆flags (banderas): {tcp_layer.flags}\n"
            l4_output_text += f"  ☆checksum: {hex(tcp_layer.chksum)}\n"

        elif packet.haslayer(scapy.UDP):
            udp_layer = packet[scapy.UDP]
            l4_output_text += "\n[datagrama - udp]\n"
            l4_output_text += f"  ☆puerto origen: {udp_layer.sport}\n"
            l4_output_text += f"  ☆puerto destino: {udp_layer.dport}\n"
            l4_output_text += f"  ☆longitud (len): {udp_layer.len}\n"
            l4_output_text += f"  ☆checksum: {hex(udp_layer.chksum)}\n"

        elif packet.haslayer(scapy.ICMP):
            icmp_layer = packet[scapy.ICMP]
            l4_output_text += "\n[capa 3/4: icmp]\n"
            l4_output_text += f"  ☆tipo: {icmp_layer.type} ({(icmp_layer.type, icmp_layer.code)})\n"
            l4_output_text += f"  ☆checksum: {hex(icmp_layer.chksum)}\n"

        # Añade separadores
        if l4_output_text.strip():
            l4_output_text += "-" * 25 + "\n"

        if l2_l3_output_text.strip():
            l2_l3_output_text += "-" * 25 + "\n"

        # actualiza los cuadros de texto de forma segura desde el hilo
        self.l2_l3_output.after(0, self.update_outputs, l2_l3_output_text, l4_output_text)

    # Lógica de optimización del log
    def _check_and_trim_log(self, textbox):
        """Borra las primeras 100 líneas si el log excede MAX_LINES (500)."""
        # Comprueba si el widget tiene contenido
        if textbox.index("end-1c") != "1.0":
            # Obtiene el número de línea actual
            current_line = int(textbox.index("end-1c").split(".")[0])

            if current_line > MAX_LINES:
                # Borra las primeras 100 líneas
                textbox.delete("1.0", "100.0")
                textbox.insert("end", "\n[OPTIMIZACIÓN: log truncado]\n")

    def update_outputs(self, l2_l3_text, l4_text):
        # Actualiza el visor de Capas 2/3
        if l2_l3_text.strip():
            self._check_and_trim_log(self.l2_l3_output)
            self.l2_l3_output.insert("end", l2_l3_text)
            self.l2_l3_output.see("end")

        # Actualiza el visor de Capa 4
        if l4_text.strip():
            self._check_and_trim_log(self.l4_output)
            self.l4_output.insert("end", l4_text)
            self.l4_output.see("end")

    # HILOS PARA SNIFFING SIN BLOQUEAR LA GUI
    def start_sniffing_thread(self):
        self.selected_iface = self.iface_var.get()
        self.is_sniffing = True

        # Borra el contenido de AMBOS visores
        self.l2_l3_output.delete("1.0", "end")
        self.l4_output.delete("1.0", "end")

        self.l2_l3_output.insert("end", f"¡capturando en: {self.selected_iface}! (ﾉ◕ヮ◕)ﾉ*:･ﾟ✧\n")

        # función que se ejecuta en el hilo (usa la función de scapy)
        def run_sniff():
            # stop_filter usa la bandera self.is_sniffing para detenerse
            scapy.sniff(
                iface=self.selected_iface,
                store=False,
                prn=self.sniffed_packet,
                stop_filter=lambda x: not self.is_sniffing,
            )

        self.sniff_thread = threading.Thread(target=run_sniff, daemon=True)
        self.sniff_thread.start()

    def stop_sniffing(self):
        if self.is_sniffing:
            self.is_sniffing = False
            self.l2_l3_output.insert("end", "\n deteniendo sniffer(´-ω-`) ...\n")  # Mensaje en el visor principal (L2/L3)

    def toggle_sniffing(self):
        if self.is_sniffing:
            self.stop_sniffing()
            self.start_button.configure(text="iniciar", fg_color=PURPLE_NEON, hover_color=PINK_PASTEL)
        else:
            self.start_sniffing_thread()
            self.start_button.configure(text="detener", fg_color="#FF0000", hover_color="#CC0000")


# EJECUCION EN EL MAIN
if __name__ == "__main__":
    app = SnifferApp()

    # función de limpieza al cerrar la ventana
    def on_closing():
        app.stop_sniffing()
        app.destroy()

    app.protocol("WM_DELETE_WINDOW", on_closing)
    app.mainloop()