
import os
import urllib.request
import urllib.error
from dotenv import load_dotenv

load_dotenv()

url = os.getenv("SUPABASE_URL")
key = os.getenv("SUPABASE_KEY")

if not url or not key:
    print("ERROR: Faltan credenciales en el archivo .env")
else:
    try:
        solicitud = urllib.request.Request(
            f"{url}/auth/v1/health",
            headers={"apikey": key},
            method="GET"
        )

        with urllib.request.urlopen(solicitud, timeout=15) as respuesta:
            if respuesta.status == 200:
                print("CONEXION EXITOSA CON SUPABASE")
            else:
                print("Respuesta inesperada:", respuesta.status)

    except urllib.error.HTTPError as error:
        print("Error HTTP:", error.code)
        print("Revisa la URL y la clave publicable.")
    except Exception as error:
        print("No se pudo conectar:", error)
