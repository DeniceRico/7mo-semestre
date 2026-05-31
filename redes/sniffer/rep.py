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
        
        self.title("Sniffer") # establece el título de la ventana.
        self.geometry("900x600") # establece el tamaño inicial de la ventana a 900x600 píxeles.
        
        # variables de estado inicio de la definición de variables de control de la aplicación.
        self.sniff_thread = None # inicializa la variable que contendrá el hilo de captura (thread).
        self.is_sniffing = False # bandera booleana para indicar si el sniffer está activo.
        self.selected_iface = None # almacena el nombre de la interfaz de red seleccionada.
        self.interfaces = scapy.get_if_list() # obtiene la lista de interfaces de red disponibles usando scapy.
        
        # configuración de grids principal 
        self.grid_columnconfigure(0, weight=1) # hace que la columna 0 (la única) se expanda horizontalmente.
        self.grid_rowconfigure(0, weight=1) # hace que la fila 0 (donde están los resultados) tome la mayor parte del espacio vertical.
        self.grid_rowconfigure(1, weight=0) # establece que la fila 1 (controles inferiores) tenga una altura fija.

        
        # MARCO PARA RESULTADOS
        self.result_frame = ctk.CTkFrame(self) # crea un nuevo marco (frame) dentro de la ventana principal.
        self.result_frame.grid(row=0, column=0, padx=20, pady=(20, 10), sticky="nsew") # coloca el marco en la fila 0 y columna 0, ocupando todo el espacio disponible (nsew).
        self.result_frame.grid_columnconfigure(0, weight=1) # asegura que la columna del marco de resultados se expanda.
        self.result_frame.grid_rowconfigure(0, weight=1) # asegura que la fila del marco de resultados se expanda verticalmente.

        # cuadro de texto para mostrar los resultados ,configuración del área de texto para la salida de paquetes.
        self.output_text = ctk.CTkTextbox(self.result_frame, wrap="word", # crea el widget de cuadro de texto dentro del frame de resultados y envuelve las palabras.
                                         font=("consolas", 12), # establece la fuente y el tamaño del texto.
                                         fg_color=DARK_BG,  # establece el color de fondo del cuadro de texto.
                                         text_color=TEXT_CYAN, # establece el color del texto.
                                         scrollbar_button_color=PINK_PASTEL, # establece el color del botón de la barra de desplazamiento.
                                         scrollbar_button_hover_color=ACCENT_HOVER) # establece el color del botón de la barra de desplazamiento al pasar el ratón.
        self.output_text.grid(row=0, column=0, sticky="nsew", padx=10, pady=10) # coloca el cuadro de texto dentro del result_frame, expandiéndose completamente.
        self.output_text.insert("end", "selecciona una interfaz e inicia el sniffer (•̀ᴗ•́) \n") # inserta el mensaje inicial al final del cuadro de texto.

        
        # MARCO PARA LOS CONTROLES
        self.control_frame = ctk.CTkFrame(self) # crea el marco de control dentro de la ventana principal.
        self.control_frame.grid(row=1, column=0, padx=20, pady=(0, 20), sticky="ew") # coloca el marco en la fila 1 (abajo), expandiéndose horizontalmente (ew).
        self.control_frame.columnconfigure(2, weight=1) # da peso a la columna 2 para empujar los elementos a los lados y centrar el espacio.

        # dropdown de interfaces
        self.iface_label = ctk.CTkLabel(self.control_frame, text="interfaz", text_color=PINK_PASTEL) # crea la etiqueta "interfaz".
        self.iface_label.grid(row=0, column=0, padx=10, pady=10) # coloca la etiqueta en la primera columna del frame de control.
        
        self.iface_var = ctk.StringVar(value=self.interfaces[0] if self.interfaces else "no hay interfaces") # crea una variable string para almacenar la interfaz seleccionada y establece el valor inicial.
        self.iface_menu = ctk.CTkOptionMenu(self.control_frame, values=self.interfaces, variable=self.iface_var, # crea el menú desplegable con la lista de interfaces.
                                             fg_color=PINK_PASTEL, button_color=ACCENT_HOVER, text_color="#000000") # aplica estilos al menú desplegable.
        self.iface_menu.grid(row=0, column=1, padx=10, pady=10) # coloca el menú desplegable al lado de la etiqueta.

        # botón de inicio/parada (el corazón del sniffer) 
        self.start_button = ctk.CTkButton(self.control_frame, text="iniciar", # crea el botón de inicio/parada con el texto "iniciar".
                                         command=self.toggle_sniffing, # asocia el método toggle_sniffing al evento click del botón.
                                         fg_color=PURPLE_NEON, # establece el color de fondo del botón.
                                         hover_color=PINK_PASTEL, # establece el color al pasar el ratón.
                                         text_color="#FFFFFF") # establece el color del texto del botón.
        self.start_button.grid(row=0, column=3, padx=10, pady=10) # coloca el botón en la columna 3, alineado a la derecha.
        
    # LÓGICA DE SNIFFING Y PROCESAMIENTO DE PAQUETES
    def sniffed_packet(self, packet): # define el método que se llama por scapy para cada paquete.
        
        output = "" # inicializa una cadena vacía para construir el resultado del paquete.
        
        # análisis del frame (capa 2: ethernet) 
        if packet.haslayer(scapy.Ether): # comprueba si el paquete contiene la capa ethernet (capa 2).
            ether_layer = packet[scapy.Ether] # extrae la capa ethernet del paquete.
            output += "\n[layer 2: frame - ethernet]\n" # añade la cabecera de la capa 2 al output.
            output += f"  ☆mac origen (source): {ether_layer.src}\n" # añade la dirección mac de origen.
            output += f"  ☆mac destino (destination): {ether_layer.dst}\n" # añade la dirección mac de destino.
            output += f"  ☆tipo (next protocol): {hex(ether_layer.type)}\n" # añade el tipo de protocolo superior (ej. ip).
            
        # análisis del datagrama (capa 3: ip) 
        if packet.haslayer(scapy.IP): # comprueba si el paquete contiene la capa ip (capa 3).
            ip_layer = packet[scapy.IP] # extrae la capa ip del paquete.
            output += "[layer 3: datagrama - ip]\n" # añade la cabecera de la capa 3 al output.
            output += f"  ☆versión de ip: {ip_layer.version}\n" # añade la versión del protocolo ip.
            output += f"  ☆longitud encabezado (ihl): {ip_layer.ihl * 4} bytes\n" # añade la longitud del encabezado ip.
            output += f"  ☆tipo de servicio (tos): {ip_layer.tos}\n" # añade el campo tipo de servicio (tos).
            output += f"  ☆longitud total (total length): {ip_layer.len} bytes\n" # añade la longitud total del datagrama ip.
            output += f"  ☆identificación (id): {ip_layer.id}\n" # añade el campo de identificación.
            output += f"  ☆flags (banderas): {ip_layer.flags}\n" # añade el campo de banderas (fragmentación).
            output += f"  ☆fragment offset: {ip_layer.frag}\n" # añade el desplazamiento del fragmento.
            output += f"  ☆time to live (ttl): {ip_layer.ttl}\n" # añade el campo time to live (ttl).
            output += f"  ☆protocolo superior: {ip_layer.proto}\n" # añade el protocolo de la capa superior (ej. tcp/udp).
            output += f"  ☆checksum encabezado: {hex(ip_layer.chksum)}\n" # añade el checksum del encabezado ip.
            output += f"  ☆ip origen (source ip): {ip_layer.src}\n" # añade la dirección ip de origen.
            output += f"  ☆ip destino (destination ip): {ip_layer.dst}\n" # añade la dirección ip de destino.
            
        output += "-" * 25 + "\n" # añade un separador de línea al final del paquete.
        
        # actualiza el cuadro de texto de forma segura desde el hilo , llamada para actualizar la gui.
        self.output_text.after(0, self.update_output, output) # usa after(0) para ejecutar update_output en el hilo principal de la gui.

    def update_output(self, text): # define el método para actualizar el cuadro de texto.
        
        # límite de líneas para evitar que la memoria se sature, inicio del control de tamaño del log.
        if self.output_text.index('end-1c') != '1.0': # comprueba si hay texto presente en el widget.
            if int(self.output_text.index('end-1c').split('.')[0]) > 500: # si el número de línea actual es mayor a 500.
                self.output_text.delete('1.0', '100.0') # borra las primeras 100 líneas (mantiene solo las más recientes).
                self.output_text.insert("end", "\n[optimización] \n") # inserta un mensaje de log truncado.
        
        self.output_text.insert("end", text) # inserta el texto del nuevo paquete al final del cuadro.
        self.output_text.see("end") # desplaza la vista automáticamente hasta el final para ver el nuevo paquete.

    #HILOS PARA SNIFFING SIN BLOQUEAR LA GUI
    def start_sniffing_thread(self): # define el método para iniciar la captura en un nuevo hilo.
        self.selected_iface = self.iface_var.get() # obtiene la interfaz de red seleccionada del menú desplegable.
        self.is_sniffing = True # establece la bandera de sniffer activo a true.
        self.output_text.delete('1.0', 'end') # borra todo el contenido anterior del cuadro de texto.
        self.output_text.insert("end", f"¡capturando en: {self.selected_iface}! (ﾉ◕ヮ◕)ﾉ*:･ﾟ✧\n") # inserta un mensaje de inicio de captura.
        
        # función que se ejecuta en el hilo (usa la función de scapy), función objetivo para el hilo.
        def run_sniff(): # define la función que ejecutará el sniffer de scapy.
            scapy.sniff(iface=self.selected_iface, store=False, prn=self.sniffed_packet, stop_filter=lambda x: not self.is_sniffing) # llama a scapy.sniff: captura en la interfaz seleccionada, no almacena paquetes, usa sniffed_packet como callback, y se detiene cuando is_sniffing es false.
        
        self.sniff_thread = threading.Thread(target=run_sniff, daemon=True) # crea un nuevo objeto thread, asignándole run_sniff como objetivo y estableciéndolo como daemon.
        self.sniff_thread.start() # inicia la ejecución del nuevo hilo de captura.

    def stop_sniffing(self): # define el método para detener la captura.
        
        if self.is_sniffing: # comprueba si el sniffer está actualmente activo.
            self.is_sniffing = False # establece la bandera a false, lo que activará el stop_filter de scapy para detener el sniffer.
            self.output_text.insert("end", "\n deteniendo sniffer(´-ω-`) ...\n") # inserta un mensaje de detención en la consola.

    def toggle_sniffing(self): # define el método que alterna entre iniciar y detener la captura.
        if self.is_sniffing: # si está activo, entonces...
            self.stop_sniffing() # llama al método para detener la captura.
            self.start_button.configure(text="iniciar", fg_color=PURPLE_NEON, hover_color=PINK_PASTEL) # cambia el texto y color del botón a "iniciar".
        else: # si está inactivo, entonces...
            self.start_sniffing_thread() # llama al método para iniciar la captura.
            self.start_button.configure(text="detener", fg_color="#FF0000", hover_color="#CC0000") # cambia el texto y color del botón a rojo "detener".

#EJECUCION EN EL MAIN
if __name__ == "__main__": # comprueba si el script se está ejecutando directamente (no importado).
    app = SnifferApp() # crea una instancia de la aplicación snifferapp.
    # asegura que el hilo se detenga cuando se cierra la ventana, función de limpieza al cerrar la ventana.
    def on_closing(): # define la función que se ejecuta cuando el usuario intenta cerrar la ventana.
        app.stop_sniffing() # llama a stop_sniffing para detener el hilo de scapy de forma segura.
        app.destroy() # destruye la ventana principal de la gui.
    
    app.protocol("wm_delete_window", on_closing) # enlaza la función on_closing al evento de cierre de ventana (protocolo wm_delete_window).
    app.mainloop() # inicia el bucle principal de la gui (tkinter/customtkinter).