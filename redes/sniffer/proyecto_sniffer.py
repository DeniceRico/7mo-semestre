import scapy.all as scapy # importa la librería scapy para la manipulación y captura de paquetes, asignándole el alias 'scapy'.
import customtkinter as ctk # importa la librería customtkinter para la creación de la interfaz gráfica moderna, asignándole el alias 'ctk'.
import threading # importa el módulo threading para ejecutar la captura de paquetes en un hilo separado (no bloquear la gui).
import time # importa el módulo time 

# CONFIGURACIÓN DE COLORES Y APARIENCIA
PINK_PASTEL = "#FFB6C1"  # define el color rosa pastel para botones y acentos.
PURPLE_NEON = "#B030D0"  # define el color púrpura neón para el botón principal.
TEXT_CYAN = "#FFFFFF"    # define el color blanco como texto (simulando cian/neón).
DARK_BG = "#1F2124"      # define el color de fondo oscuro para la consola.
ACCENT_HOVER = "#CC8899" # define el color rosa oscuro para el efecto hover.

ctk.set_appearance_mode("Dark") # establece el modo de apariencia por defecto a 'dark'.
ctk.set_default_color_theme("blue") # establece el tema de color por defecto (aunque será sobrescrito por colores personalizados).

class SnifferApp(ctk.CTk): # define la clase principal de la aplicación gui, heredando de ctk.ctk (la ventana principal).
    
    def __init__(self): # define el constructor de la clase.
        super().__init__() # llama al constructor de la clase padre (ctk.ctk).
        
        self.title("Sniffer - Control Principal") # establece el título de la ventana.
        self.geometry("500x300") # establece el tamaño inicial de la ventana a 900x600 píxeles.
        
        # variables de estado inicio de la definición de variables de control de la aplicación.
        self.sniff_thread = None # inicializa la variable que contendrá el hilo de captura (thread).
        self.is_sniffing = False # bandera booleana para indicar si el sniffer está activo.
        self.selected_iface = None # almacena el nombre de la interfaz de red seleccionada.
        self.interfaces = scapy.get_if_list() # obtiene la lista de interfaces de red disponibles usando scapy.
        
        # Ventanas secundarias
        self.frame_window = None
        self.datagrama_window = None
        
        # configuración de grids principal
        self.grid_columnconfigure(0, weight=1) # hace que la columna 0 (la única) se expanda horizontalmente.
        self.grid_rowconfigure(0, weight=1) # hace que la fila 0 (donde están los resultados) tome la mayor parte del espacio vertical.
        self.grid_rowconfigure(1, weight=0) # establece que la fila 1 (controles inferiores) tenga una altura fija.

        # MARCO PRINCIPAL
        self.main_frame = ctk.CTkFrame(self) # crea un nuevo marco (frame) dentro de la ventana principal.
        self.main_frame.grid(row=0, column=0, padx=20, pady=20, sticky="nsew") # coloca el marco en la fila 0 y columna 0, ocupando todo el espacio disponible (nsew).
        self.main_frame.grid_columnconfigure(0, weight=1) # asegura que la columna del marco de resultados se expanda.

        # Título
        title_label = ctk.CTkLabel(self.main_frame, text="Analizador de Red", 
                                   font=("Arial", 20, "bold"), text_color=PINK_PASTEL)
        title_label.grid(row=0, column=0, pady=15)

        # Selector de interfaz
        self.iface_label = ctk.CTkLabel(self.main_frame, text="Selecciona una interfaz:", 
                                        text_color=PINK_PASTEL, font=("Arial", 12))
        self.iface_label.grid(row=1, column=0, pady=10)
        
        self.iface_var = ctk.StringVar(value=self.interfaces[0] if self.interfaces else "no hay interfaces") # crea una variable string para almacenar la interfaz seleccionada y establece el valor inicial.
        self.iface_menu = ctk.CTkOptionMenu(self.main_frame, values=self.interfaces, variable=self.iface_var, # crea el menú desplegable con la lista de interfaces.
                                             fg_color=PINK_PASTEL, button_color=ACCENT_HOVER, text_color="#000000", font=("Arial", 11)) # aplica estilos al menú desplegable.
        self.iface_menu.grid(row=2, column=0, pady=10, sticky="ew")

        # Botón iniciar/detener
        self.start_button = ctk.CTkButton(self.main_frame, text="Iniciar Captura", # crea el botón de inicio/parada con el texto "iniciar".
                                         command=self.toggle_sniffing, # asocia el método toggle_sniffing al evento click del botón.
                                         fg_color=PURPLE_NEON, # establece el color de fondo del botón.
                                         hover_color=PINK_PASTEL, # establece el color al pasar el ratón.
                                         text_color="#FFFFFF", font=("Arial", 12, "bold"),
                                         height=40) # establece el alto del botón.
        self.start_button.grid(row=3, column=0, pady=20, sticky="ew") # coloca el botón en la columna 3, alineado a la derecha.
        
        # Estado
        self.status_label = ctk.CTkLabel(self.main_frame, text="Estado: Detenido",
                                        text_color="#FF6B6B", font=("Arial", 11))
        self.status_label.grid(row=4, column=0, pady=10)

        # Información
        info_label = ctk.CTkLabel(self.main_frame, 
                                 text="Las ventanas de Frame y Datagrama se abrirán\nautomáticamente al iniciar la captura",
                                 text_color="#B0B0B0", font=("Arial", 10))
        info_label.grid(row=5, column=0, pady=15)

    # LÓGICA DE SNIFFING Y PROCESAMIENTO DE PAQUETES
    def sniffed_packet(self, packet): # define el método que se llama por scapy para cada paquete.
        
        # Análisis del frame (capa 2)
        if packet.haslayer(scapy.Ether) and self.frame_window:
            ether_layer = packet[scapy.Ether]
            self.frame_window.add_packet({
                "src_mac": ether_layer.src,
                "dst_mac": ether_layer.dst,
                "type": hex(ether_layer.type)
            })
        
        # Análisis del datagrama (capa 3)
        if packet.haslayer(scapy.IP) and self.datagrama_window:
            ip_layer = packet[scapy.IP]
            self.datagrama_window.add_packet({
                "version": ip_layer.version,
                "ihl": ip_layer.ihl * 4,
                "tos": ip_layer.tos,
                "total_length": ip_layer.len,
                "id": ip_layer.id,
                "flags": ip_layer.flags,
                "frag": ip_layer.frag,
                "ttl": ip_layer.ttl,
                "proto": ip_layer.proto,
                "chksum": hex(ip_layer.chksum),
                "src": ip_layer.src,
                "dst": ip_layer.dst
            })

    def start_sniffing_thread(self): # define el método para iniciar la captura en un nuevo hilo.
        self.selected_iface = self.iface_var.get() # obtiene la interfaz de red seleccionada del menú desplegable.
        self.is_sniffing = True # establece la bandera de sniffer activo a true.
        
        # Abrir ventanas secundarias
        if not self.frame_window:
            self.frame_window = FrameWindow()
        else:
            self.frame_window.clear()
            
        if not self.datagrama_window:
            self.datagrama_window = DatagramaWindow()
        else:
            self.datagrama_window.clear()
        
        self.status_label.configure(text=f"Estado: Capturando en {self.selected_iface}", 
                                   text_color="#4CAF50")
        
        # función que se ejecuta en el hilo (usa la función de scapy), función objetivo para el hilo.
        def run_sniff(): # define la función que ejecutará el sniffer de scapy.
            scapy.sniff(iface=self.selected_iface, store=False, prn=self.sniffed_packet, stop_filter=lambda x: not self.is_sniffing) # llama a scapy.sniff: captura en la interfaz seleccionada, no almacena paquetes, usa sniffed_packet como callback, y se detiene cuando is_sniffing es false.
        
        self.sniff_thread = threading.Thread(target=run_sniff, daemon=True) # crea un nuevo objeto thread, asignándole run_sniff como objetivo y estableciéndolo como daemon.
        self.sniff_thread.start() # inicia la ejecución del nuevo hilo de captura.

    def stop_sniffing(self): # define el método para detener la captura.
        
        if self.is_sniffing: # comprueba si el sniffer está actualmente activo.
            self.is_sniffing = False # establece la bandera a false, lo que activará el stop_filter de scapy para detener el sniffer.
            self.status_label.configure(text="Estado: Detenido", text_color="#FF6B6B")

    def toggle_sniffing(self): # define el método que alterna entre iniciar y detener la captura.
        if self.is_sniffing: # si está activo, entonces...
            self.stop_sniffing() # llama al método para detener la captura.
            self.start_button.configure(text="Iniciar Captura", fg_color=PURPLE_NEON, 
                                       hover_color=PINK_PASTEL) # cambia el texto y color del botón a "iniciar".
        else: # si está inactivo, entonces...
            self.start_sniffing_thread() # llama al método para iniciar la captura.
            self.start_button.configure(text="Detener Captura", fg_color="#FF0000", 
                                       hover_color="#CC0000") # cambia el texto y color del botón a rojo "detener".

class FrameWindow(ctk.CTkToplevel):
    def __init__(self):
        super().__init__()
        self.title("Detalles de Frame (Capa 2 - Ethernet)")
        self.geometry("700x500")
        
        # Configuración
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(1, weight=1)
        
        # Título
        title = ctk.CTkLabel(self, text="Análisis de Frame (Capa 2)", 
                            font=("Arial", 16, "bold"), text_color=PINK_PASTEL)
        title.grid(row=0, column=0, pady=10)
        
        # Área de texto
        self.text_box = ctk.CTkTextbox(self, wrap="word", font=("Consolas", 11),
                                      fg_color=DARK_BG, text_color=TEXT_CYAN,
                                      scrollbar_button_color=PINK_PASTEL,
                                      scrollbar_button_hover_color=ACCENT_HOVER)
        self.text_box.grid(row=1, column=0, sticky="nsew", padx=10, pady=10)
        
        self.packet_count = 0
    
    def add_packet(self, data):
        self.packet_count += 1
        output = f"\n[Paquete #{self.packet_count}]\n"
        output += f"  ☆MAC Origen: {data['src_mac']}\n"
        output += f"  ☆MAC Destino: {data['dst_mac']}\n"
        output += f"  ☆Tipo (Next Protocol): {data['type']}\n"
        output += "-" * 40 + "\n"
        
        # Limitar líneas
        if int(self.text_box.index('end-1c').split('.')[0]) > 300:
            self.text_box.delete('1.0', '50.0')
        
        self.text_box.insert("end", output)
        self.text_box.see("end")
    
    def clear(self):
        self.text_box.delete('1.0', 'end')
        self.packet_count = 0


class DatagramaWindow(ctk.CTkToplevel):
    def __init__(self):
        super().__init__()
        self.title("Detalles de Datagrama (Capa 3 - IP)")
        self.geometry("700x500")
        
        # Configuración
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(1, weight=1)
        
        # Título
        title = ctk.CTkLabel(self, text="Análisis de Datagrama (Capa 3 - IP)", 
                            font=("Arial", 16, "bold"), text_color=PINK_PASTEL)
        title.grid(row=0, column=0, pady=10)
        
        # Área de texto
        self.text_box = ctk.CTkTextbox(self, wrap="word", font=("Consolas", 11),
                                      fg_color=DARK_BG, text_color=TEXT_CYAN,
                                      scrollbar_button_color=PINK_PASTEL,
                                      scrollbar_button_hover_color=ACCENT_HOVER)
        self.text_box.grid(row=1, column=0, sticky="nsew", padx=10, pady=10)
        
        self.packet_count = 0
    
    def add_packet(self, data):
        self.packet_count += 1
        output = f"\n[Paquete #{self.packet_count}]\n"
        output += f"  ☆Versión IP: {data['version']}\n"
        output += f"  ☆Longitud Encabezado (IHL): {data['ihl']} bytes\n"
        output += f"  ☆Tipo de Servicio (TOS): {data['tos']}\n"
        output += f"  ☆Longitud Total: {data['total_length']} bytes\n"
        output += f"  ☆Identificación (ID): {data['id']}\n"
        output += f"  ☆Flags: {data['flags']}\n"
        output += f"  ☆Fragment Offset: {data['frag']}\n"
        output += f"  ☆Time to Live (TTL): {data['ttl']}\n"
        output += f"  ☆Protocolo Superior: {data['proto']}\n"
        output += f"  ☆Checksum: {data['chksum']}\n"
        output += f"  ☆IP Origen: {data['src']}\n"
        output += f"  ☆IP Destino: {data['dst']}\n"
        output += "-" * 40 + "\n"
        
        # Limitar líneas
        if int(self.text_box.index('end-1c').split('.')[0]) > 300:
            self.text_box.delete('1.0', '50.0')
        
        self.text_box.insert("end", output)
        self.text_box.see("end")
    
    def clear(self):
        self.text_box.delete('1.0', 'end')
        self.packet_count = 0


#EJECUCION EN EL MAIN
if __name__ == "__main__": # comprueba si el script se está ejecutando directamente (no importado).
    app = SnifferApp() # crea una instancia de la aplicación snifferapp.
    # asegura que el hilo se detenga cuando se cierra la ventana, función de limpieza al cerrar la ventana.
    def on_closing(): # define la función que se ejecuta cuando el usuario intenta cerrar la ventana.
        app.stop_sniffing() # llama a stop_sniffing para detener el hilo de scapy de forma segura.
        app.destroy() # destruye la ventana principal de la gui.
    
    app.protocol("wm_delete_window", on_closing) # enlaza la función on_closing al evento de cierre de ventana (protocolo wm_delete_window).
    app.mainloop() # inicia el bucle principal de la gui (tkinter/customtkinter).