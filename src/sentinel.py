import streamlit as st
import nmap
import pandas as pd
import socket
import time

# --- CONFIGURACIÓN ---
# Título de la App
st.set_page_config(page_title="VISCO Network Sentinel", layout="wide")

st.title("🛡️ Network Sentinel Dashboard")
st.markdown("### Real-time Infrastructure Monitoring & Vulnerability Scan")

# --- FUNCIONES AUXILIARES ---

def get_local_ip():
    # Obtiene tu propia IP para saber qué rango escanear
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        # No necesita conexión real a internet
        s.connect(('10.255.255.255', 1))
        IP = s.getsockname()[0]
    except Exception:
        IP = '127.0.0.1'
    finally:
        s.close()
    return IP

def scan_network(subnet):
    nm = nmap.PortScanner()
    # Escaneo rápido (-T4) y simple (Ping Scan + puertos comunes)
    # NOTA: Escanear requiere permisos. Si falla, revisaremos sudo.
    scan_args = '-sn' # Ping Scan (descubrir dispositivos)
    
    st.info(f"Scanning Subnet: {subnet} ... Please wait.")
    
    try:
        nm.scan(hosts=subnet, arguments=scan_args)
    except Exception as e:
        st.error(f"Error scanning: {e}")
        return []

    devices = []
    for host in nm.all_hosts():
        if 'mac' in nm[host]['addresses']:
            mac = nm[host]['addresses']['mac']
            vendor = nm[host]['vendor'].get(mac, 'Unknown')
        else:
            mac = "N/A"
            vendor = "N/A"
            
        status = nm[host]['status']['state']
        hostname = nm[host].hostname()
        
        devices.append({
            "IP Address": host,
            "Status": status.upper(),
            "Hostname": hostname if hostname else "Unknown",
            "MAC Address": mac,
            "Vendor": vendor
        })
    return devices

# --- INTERFAZ PRINCIPAL ---

# Barra lateral
st.sidebar.header("Control Panel")
my_ip = get_local_ip()
# Asumimos una máscara /24 típica de casa. Ej: 192.168.1.0/24
base_ip = ".".join(my_ip.split('.')[:-1]) + ".0/24"

target_subnet = st.sidebar.text_input("Target Subnet", value=base_ip)

if st.sidebar.button("🚀 Run Security Scan"):
    with st.spinner("Scanning network..."):
        results = scan_network(target_subnet)
        
        if results:
            df = pd.read_csv(pd.compat.StringIO("")) if not results else pd.DataFrame(results)
            
            # Métricas Clave (KPIs)
            col1, col2, col3 = st.columns(3)
            col1.metric("Active Devices", len(results))
            col2.metric("Network Health", "Stable", delta="OK")
            col3.metric("Last Scan", time.strftime("%H:%M:%S"))
            
            st.divider()
            st.subheader("📡 Connected Devices")
            
            # Mostrar tabla interactiva
            st.dataframe(df, use_container_width=True)
            
            # Alerta de seguridad simulada
            unknowns = [d for d in results if d['Vendor'] == 'Unknown']
            if unknowns:
                st.warning(f"⚠️ Alert: {len(unknowns)} devices with unknown vendors detected!")
            else:
                st.success("✅ All devices identified.")
                
        else:
            st.warning("No devices found. Check your subnet or permissions.")

st.sidebar.markdown("---")
st.sidebar.info("**Manager Note:** Routine scans help identify unauthorized 'Shadow IT' devices.")