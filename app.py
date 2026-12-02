import os
import secrets
import hmac
from datetime import datetime
from functools import wraps

from flask import (
    Flask,
    render_template,
    render_template_string,
    request,
    redirect,
    url_for,
    session,
    flash,
    g
)

from dotenv import load_dotenv
from supabase import create_client

try:
    from supabase import AuthClientOptions
    SUPABASE_AUTH_VERSION = "modern"
except ImportError:
    from supabase.client import ClientOptions as SupabaseClientOptions
    SUPABASE_AUTH_VERSION = "legacy"


# =====================================================
# 1. CONFIGURACIÓN GENERAL
# =====================================================

load_dotenv()

app = Flask(__name__)

app.secret_key = os.getenv("FLASK_SECRET_KEY")

if not app.secret_key:
    raise RuntimeError("Falta FLASK_SECRET_KEY en el archivo .env")

SUPABASE_URL = os.getenv("SUPABASE_URL")
SUPABASE_KEY = os.getenv("SUPABASE_KEY")
SUPABASE_SERVICE_ROLE_KEY = os.getenv("SUPABASE_SERVICE_ROLE_KEY")

if not SUPABASE_URL or not SUPABASE_KEY:
    raise RuntimeError(
        "Faltan SUPABASE_URL o SUPABASE_KEY en el archivo .env"
    )

app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=False,
    PERMANENT_SESSION_LIFETIME=60 * 60 * 8
)

print("=" * 60)
print("SALOMÉ MUEBLES - SERVIDOR INICIADO")
print("ARCHIVO APP:", os.path.abspath(__file__))
print("SUPABASE URL:", bool(SUPABASE_URL))
print("SUPABASE KEY:", bool(SUPABASE_KEY))
print("SUPABASE SERVICE ROLE:", bool(SUPABASE_SERVICE_ROLE_KEY))
print("VERSIÓN DE CONFIGURACIÓN AUTH:", SUPABASE_AUTH_VERSION)
print("=" * 60)


# =====================================================
# 2. CLIENTES SUPABASE Y SEGURIDAD
# =====================================================

class FlaskSessionStorage:
    """Conserva el verificador PKCE entre solicitudes HTTP."""

    def get_item(self, key):
        return session.get("_supabase_storage_" + key)

    def set_item(self, key, value):
        session["_supabase_storage_" + key] = value

    def remove_item(self, key):
        session.pop("_supabase_storage_" + key, None)


def crear_cliente():
    almacenamiento = FlaskSessionStorage()

    if SUPABASE_AUTH_VERSION == "modern":
        return create_client(
            SUPABASE_URL,
            SUPABASE_KEY,
            auth=AuthClientOptions(
                flow_type="pkce",
                session_storage=almacenamiento
            )
        )

    opciones = SupabaseClientOptions(
        storage=almacenamiento,
        flow_type="pkce"
    )

    return create_client(
        SUPABASE_URL,
        SUPABASE_KEY,
        options=opciones
    )


def crear_cliente_admin():
    if not SUPABASE_SERVICE_ROLE_KEY:
        raise RuntimeError(
            "Falta SUPABASE_SERVICE_ROLE_KEY en el archivo .env"
        )

    return create_client(
        SUPABASE_URL,
        SUPABASE_SERVICE_ROLE_KEY
    )


def generar_token_csrf():
    if not session.get("csrf_token"):
        session["csrf_token"] = secrets.token_urlsafe(32)

    return session["csrf_token"]


def validar_token_csrf():
    token_sesion = session.get("csrf_token", "")
    token_formulario = request.form.get("csrf_token", "")

    return bool(
        token_sesion
        and token_formulario
        and hmac.compare_digest(token_sesion, token_formulario)
    )


# =====================================================
# 3. PROMOCIONES
# =====================================================

def obtener_promocion_del_dia():
    dias = {
        0: {
            "dia": "Lunes",
            "promo": "Lunes de Envíos Gratis en todo mobiliario"
        },
        1: {
            "dia": "Martes",
            "promo": "Martes de Alcobas: 15% de descuento en camas y closets"
        },
        2: {
            "dia": "Miércoles",
            "promo": "Miércoles de Salas Modulares: Bonos especiales"
        },
        3: {
            "dia": "Jueves",
            "promo": "Jueves de Comedores de Lujo: 10% OFF"
        },
        4: {
            "dia": "Viernes",
            "promo": "Viernes de Flash Sale: Ofertas de Fin de Semana"
        },
        5: {
            "dia": "Sábado",
            "promo": "Fin de Semana Salomé: Diseños exclusivos con entrega express"
        },
        6: {
            "dia": "Domingo",
            "promo": "Domingo de Planificación de Interiores: Asesoría gratis"
        }
    }

    return dias[datetime.now().weekday()]


# =====================================================
# 4. CARGAR PRODUCTOS Y CATEGORÍAS DEL CATÁLOGO
# =====================================================

def obtener_catalogo_publico():
    """
    Consulta categorías activas y productos activos publicados
    desde Supabase.

    Convierte los campos de la base de datos al formato que
    utiliza catalogo.html.
    """

    cliente = crear_cliente()

    respuesta_categorias = (
        cliente.table("categorias_productos")
        .select(
            "id,nombre,slug,descripcion,imagen_url,orden"
        )
        .eq("activo", True)
        .order("orden")
        .execute()
    )

    categorias = respuesta_categorias.data or []

    categorias_por_id = {
        str(categoria["id"]): categoria
        for categoria in categorias
    }

    respuesta_productos = (
        cliente.table("productos")
        .select(
            "id,categoria_id,nombre,slug,descripcion,"
            "descripcion_corta,precio,precio_anterior,"
            "imagen_url,galeria,materiales,acabados,"
            "colores,medidas,peso,caracteristicas,"
            "referencia,stock,destacado,publicado,"
            "activo,orden"
        )
        .eq("activo", True)
        .eq("publicado", True)
        .order("orden")
        .order("nombre")
        .execute()
    )

    productos = respuesta_productos.data or []

    for producto in productos:

        categoria = categorias_por_id.get(
            str(producto.get("categoria_id"))
        )

        producto["categoria"] = (
            categoria.get("nombre")
            if categoria
            else "Colección Salomé"
        )

        producto["categoria_slug"] = (
            categoria.get("slug")
            if categoria
            else "otros"
        )

        # Imagen principal del producto.
        producto["imagen"] = producto.get("imagen_url") or ""

        # Si no existe imagen principal, utiliza la primera
        # fotografía de la galería.
        if not producto["imagen"]:

            galeria = producto.get("galeria") or []

            if isinstance(galeria, list) and galeria:

                primera = galeria[0]

                if isinstance(primera, str):
                    producto["imagen"] = primera

                elif isinstance(primera, dict):
                    producto["imagen"] = (
                        primera.get("url")
                        or primera.get("imagen_url")
                        or ""
                    )

        # Descripción compatible con catalogo.html.
        producto["descripcion"] = (
            producto.get("descripcion_corta")
            or producto.get("descripcion")
            or "Descubre los detalles de este diseño."
        )

    return productos, categorias


# =====================================================
# 5. CARGAR USUARIO, PERFIL, ROL Y PERMISOS
# =====================================================

@app.before_request
def cargar_usuario():
    g.usuario = None
    g.permisos = set()
    g.rol = None

    usuario_id = session.get("usuario_id")
    access_token = session.get("access_token")

    if not usuario_id or not access_token:
        return

    try:
        cliente = crear_cliente()
        cliente.postgrest.auth(access_token)

        perfil_respuesta = (
            cliente.table("perfiles")
            .select(
                "usuario_id,nombre_completo,correo,rol_id,activo"
            )
            .eq("usuario_id", usuario_id)
            .limit(1)
            .execute()
        )

        perfiles = perfil_respuesta.data or []

        if not perfiles:
            print("USUARIO: No se encontró el perfil.")
            session.clear()
            return

        perfil = perfiles[0]

        if not perfil.get("activo"):
            print("USUARIO: Perfil inactivo.")
            session.clear()
            return

        rol_respuesta = (
            cliente.table("roles")
            .select("nombre")
            .eq("id", perfil["rol_id"])
            .limit(1)
            .execute()
        )

        roles = rol_respuesta.data or []

        if not roles:
            print("USUARIO: No tiene un rol asignado.")
            session.clear()
            return

        rol = roles[0]["nombre"]

        relaciones = (
            cliente.table("roles_permisos")
            .select("permiso_id")
            .eq("rol_id", perfil["rol_id"])
            .execute()
        )

        permiso_ids = [
            item["permiso_id"]
            for item in (relaciones.data or [])
        ]

        permisos = set()

        if permiso_ids:
            permisos_respuesta = (
                cliente.table("permisos")
                .select("codigo")
                .in_("id", permiso_ids)
                .execute()
            )

            permisos = {
                item["codigo"]
                for item in (permisos_respuesta.data or [])
            }

        asignaciones = (
            cliente.table("asignaciones_permisos")
            .select("permiso_id")
            .eq("usuario_id", usuario_id)
            .eq("activo", True)
            .execute()
        )

        permisos_individuales_ids = [
            item["permiso_id"]
            for item in (asignaciones.data or [])
        ]

        if permisos_individuales_ids:
            permisos_individuales = (
                cliente.table("permisos_departamento")
                .select("codigo")
                .in_("id", permisos_individuales_ids)
                .eq("activo", True)
                .execute()
            )

            permisos_individuales_codigos = {
                item["codigo"]
                for item in (permisos_individuales.data or [])
            }

            permisos.update(permisos_individuales_codigos)

        g.usuario = perfil
        g.rol = rol
        g.permisos = permisos

        print("USUARIO AUTENTICADO:", perfil.get("correo"))
        print("ROL:", rol)
        print("PERMISOS CARGADOS:", len(permisos))

    except Exception as error:
        print("=" * 60)
        print("ERROR AL CARGAR EL PERFIL")
        print("TIPO:", type(error).__name__)
        print("DETALLE:", repr(error))
        print("=" * 60)

        session.clear()
        g.usuario = None
        g.rol = None
        g.permisos = set()


# =====================================================
# 6. DECORADORES DE SEGURIDAD
# =====================================================

def login_requerido(funcion):
    @wraps(funcion)
    def decorador(*args, **kwargs):
        if not g.usuario:
            flash("Inicia sesión para continuar.", "error")
            return redirect(url_for("login"))

        return funcion(*args, **kwargs)

    return decorador


def requerir_permiso(permiso):
    def decorador(funcion):
        @wraps(funcion)
        def protegida(*args, **kwargs):
            if not g.usuario:
                flash("Debes iniciar sesión.", "error")
                return redirect(url_for("login"))

            if permiso not in g.permisos:
                flash(
                    "No tienes autorización para este módulo.",
                    "error"
                )
                return redirect(url_for("index"))

            return funcion(*args, **kwargs)

        return protegida

    return decorador


def requerir_roles(*roles_permitidos):
    def decorador(funcion):
        @wraps(funcion)
        def protegida(*args, **kwargs):
            if not g.usuario:
                flash("Debes iniciar sesión.", "error")
                return redirect(url_for("login"))

            if g.rol not in roles_permitidos:
                flash(
                    "No tienes autorización para acceder.",
                    "error"
                )
                return redirect(url_for("index"))

            return funcion(*args, **kwargs)

        return protegida

    return decorador


# =====================================================
# 7. TIENDA PÚBLICA Y PROCESAMIENTO DE COMPRAS
# =====================================================

@app.route("/")
def index():
    return render_template(
        "index.html",
        promo=obtener_promocion_del_dia()
    )


@app.route("/catalogo")
def catalogo():
    try:
        productos, categorias = obtener_catalogo_publico()

        print("=" * 60)
        print("CATÁLOGO CARGADO DESDE SUPABASE")
        print("CATEGORÍAS ACTIVAS:", len(categorias))
        print("PRODUCTOS PUBLICADOS:", len(productos))
        print("=" * 60)

        return render_template(
            "catalogo.html",
            productos=productos,
            categorias=categorias,
            error_catalogo=False
        )

    except Exception as error:
        print("=" * 60)
        print("ERROR AL CARGAR EL CATÁLOGO DESDE SUPABASE")
        print("TIPO:", type(error).__name__)
        print("DETALLE:", repr(error))
        print("=" * 60)

        return render_template(
            "catalogo.html",
            productos=[],
            categorias=[],
            error_catalogo=True
        )


@app.route("/producto/<int:id>")
def producto(id):
    return render_template(
        "producto.html",
        producto_id=id
    )


@app.route("/carrito")
def carrito():
    return render_template("carrito.html")


@app.route("/checkout")
@login_requerido
def checkout():
    return render_template("checkout.html")


@app.route("/checkout/procesar", methods=["POST"])
@login_requerido
def procesar_compra():
    cliente_email = (
        request.form.get("email")
        or session.get("user_email")
    )

    producto_id = request.form.get("producto_id")

    try:
        cantidad = int(request.form.get("cantidad", 1))

        if cantidad < 1:
            raise ValueError("Cantidad no válida.")

        cliente = crear_cliente()

        print(
            f"-> Pedido procesado en base de datos para "
            f"Producto ID: {producto_id}, Cantidad: {cantidad}"
        )

        enviar_factura_cliente(
            cliente_email,
            producto_id,
            cantidad
        )

        notificar_contabilidad(producto_id, cantidad)
        alerta_zona_despachos(producto_id, cantidad)

        flash(
            "¡Compra realizada con éxito! Revisa tu correo.",
            "success"
        )

        return redirect(
            url_for(
                "factura",
                orden_id="ORDEN-SALOME-2026"
            )
        )

    except Exception as error:
        print("ERROR AL PROCESAR COMPRA:", repr(error))

        flash(
            "Ocurrió un error al procesar tu compra.",
            "error"
        )

        return redirect(url_for("checkout"))


@app.route("/factura/<orden_id>")
@login_requerido
def factura(orden_id):
    return render_template(
        "factura.html",
        orden_id=orden_id
    )


# =====================================================
# 8. FUNCIONES DE ALERTAS AUTOMÁTICAS
# =====================================================

def enviar_factura_cliente(email, producto_id, cantidad):
    print(
        f"[CORREO & SMS] Enviando factura y comprobante "
        f"al cliente: {email} "
        f"(Producto ID: {producto_id})"
    )


def notificar_contabilidad(producto_id, cantidad):
    print(
        f"[CONTABILIDAD] Asiento contable registrado "
        f"automáticamente: Producto ID {producto_id}, "
        f"Cantidad: {cantidad}"
    )


def alerta_zona_despachos(producto_id, cantidad):
    print(
        f"[LOGÍSTICA / DESPACHOS] ¡Alerta de nuevo despacho! "
        f"Preparando transporte para mueble ID {producto_id}"
    )


# =====================================================
# 9. INICIO DE SESIÓN
# =====================================================

@app.route("/login", methods=["GET", "POST"])
def login():
    print("\n" + "=" * 60)
    print("INICIO DE SESIÓN")
    print("ARCHIVO EJECUTADO:", os.path.abspath(__file__))
    print("MÉTODO:", request.method)

    if request.method == "POST":
        print("TIPO DE CONTENIDO:", request.content_type)
        print("CAMPOS RECIBIDOS:", list(request.form.keys()))

        email = (
            request.form.get("email") or ""
        ).strip().lower()

        password = request.form.get("password") or ""

        print("CORREO RECIBIDO:", bool(email))
        print("CONTRASEÑA RECIBIDA:", bool(password))

        if not email or not password:
            print("RESULTADO: FORMULARIO SIN DATOS COMPLETOS.")

            return render_template(
                "auth/login.html",
                error="Ingresa tu correo electrónico y contraseña."
            )

        try:
            print("CONECTANDO CON SUPABASE AUTH...")

            cliente = crear_cliente()

            respuesta = cliente.auth.sign_in_with_password({
                "email": email,
                "password": password
            })

            usuario = respuesta.user
            sesion_supabase = respuesta.session

            if not usuario or not sesion_supabase:
                print("SUPABASE NO DEVOLVIÓ UNA SESIÓN.")

                return render_template(
                    "auth/login.html",
                    error="No se pudo iniciar sesión. Verifica tus datos."
                )

            session.clear()
            session.permanent = True

            session["usuario_id"] = str(usuario.id)
            session["user_email"] = usuario.email
            session["access_token"] = sesion_supabase.access_token
            session["refresh_token"] = sesion_supabase.refresh_token

            print("AUTENTICACIÓN CORRECTA.")
            print("ID DEL USUARIO:", str(usuario.id))

            return redirect(url_for("destino_usuario"))

        except Exception as error:
            print("=" * 60)
            print("ERROR DE AUTENTICACIÓN SUPABASE")
            print("TIPO:", type(error).__name__)
            print("DETALLE:", repr(error))
            print("=" * 60)

            return render_template(
                "auth/login.html",
                error=(
                    "No fue posible iniciar sesión. "
                    "Verifica tus datos y revisa la terminal."
                )
            )

    print("MOSTRANDO PANTALLA DE LOGIN.")
    print("=" * 60)

    return render_template("auth/login.html")


# =====================================================
# 10. REGISTRO PÚBLICO DE CLIENTES
# =====================================================

@app.route("/registro", methods=["GET", "POST"])
def registro():
    if request.method == "POST":
        nombre = (
            request.form.get("nombre") or ""
        ).strip()

        email = (
            request.form.get("email") or ""
        ).strip().lower()

        telefono = (
            request.form.get("telefono") or ""
        ).strip()

        password = request.form.get("password") or ""
        confirmar_password = (
            request.form.get("confirmar_password") or ""
        )

        if not nombre or not email or not password or not confirmar_password:
            return render_template(
                "auth/registro.html",
                error="Completa todos los campos obligatorios."
            )

        if len(nombre) < 3:
            return render_template(
                "auth/registro.html",
                error="El nombre debe tener al menos 3 caracteres."
            )

        if "@" not in email or "." not in email.split("@")[-1]:
            return render_template(
                "auth/registro.html",
                error="Ingresa un correo electrónico válido."
            )

        if len(password) < 8:
            return render_template(
                "auth/registro.html",
                error="La contraseña debe tener al menos 8 caracteres."
            )

        if password != confirmar_password:
            return render_template(
                "auth/registro.html",
                error="Las contraseñas no coinciden."
            )

        try:
            cliente = crear_cliente()

            respuesta = cliente.auth.sign_up({
                "email": email,
                "password": password,
                "options": {
                    "data": {
                        "full_name": nombre,
                        "phone": telefono
                    },
                    "email_redirect_to": url_for(
                        "auth_callback",
                        _external=True
                    )
                }
            })

            if not respuesta.user:
                return render_template(
                    "auth/registro.html",
                    error="No fue posible crear la cuenta."
                )

            print("=" * 60)
            print("CLIENTE REGISTRADO CORRECTAMENTE")
            print("ID:", str(respuesta.user.id))
            print("CORREO:", email)
            print("TELÉFONO REGISTRADO:", bool(telefono))
            print("ROL: cliente (asignado por trigger)")
            print(
                "REDIRECCIÓN DE CONFIRMACIÓN:",
                url_for("auth_callback", _external=True)
            )
            print("=" * 60)

            flash(
                "Tu registro fue realizado correctamente. "
                "Revisa tu correo y confirma tu cuenta para poder ingresar.",
                "success"
            )

            return redirect(url_for("login"))

        except Exception as error:
            print("=" * 60)
            print("ERROR EN REGISTRO DE CLIENTE")
            print("TIPO:", type(error).__name__)
            print("DETALLE:", repr(error))
            print("=" * 60)

            return render_template(
                "auth/registro.html",
                error=(
                    "No fue posible completar el registro. "
                    "Verifica el correo e inténtalo nuevamente."
                )
            )

    return render_template("auth/registro.html")


# =====================================================
# 11. CONFIRMACIÓN DE CORREO SUPABASE
# =====================================================

@app.route("/auth/callback", methods=["GET"])
def auth_callback():
    print("\n" + "=" * 60)
    print("CALLBACK DE CONFIRMACIÓN SUPABASE")
    print("RUTA:", request.path)

    error_supabase = (
        request.args.get("error_description")
        or request.args.get("error")
    )

    codigo = request.args.get("code")

    if error_supabase:
        print("ERROR DEVUELTO POR SUPABASE:", error_supabase)

        flash(
            "No fue posible confirmar el correo. "
            "El enlace puede haber vencido o ya haber sido utilizado.",
            "error"
        )

        return redirect(url_for("login"))

    if not codigo:
        print("NO SE RECIBIÓ EL CÓDIGO DE CONFIRMACIÓN.")

        flash(
            "No se recibió un código de confirmación válido. "
            "Solicita un nuevo correo de confirmación.",
            "error"
        )

        return redirect(url_for("login"))

    try:
        cliente = crear_cliente()

        respuesta = cliente.auth.exchange_code_for_session({
            "auth_code": codigo
        })

        usuario = respuesta.user
        sesion_supabase = respuesta.session

        if not usuario or not sesion_supabase:
            raise RuntimeError(
                "Supabase no devolvió el usuario o la sesión."
            )

        session.clear()
        session.permanent = True

        session["usuario_id"] = str(usuario.id)
        session["user_email"] = usuario.email
        session["access_token"] = sesion_supabase.access_token
        session["refresh_token"] = sesion_supabase.refresh_token

        print("CORREO CONFIRMADO CORRECTAMENTE.")
        print("USUARIO:", usuario.email)
        print("ID:", str(usuario.id))
        print("=" * 60)

        flash(
            "¡Correo confirmado correctamente! "
            "Tu cuenta ya está activa.",
            "success"
        )

        return redirect(url_for("destino_usuario"))

    except Exception as error:
        print("=" * 60)
        print("ERROR AL CONFIRMAR EL CORREO")
        print("TIPO:", type(error).__name__)
        print("DETALLE:", repr(error))
        print("=" * 60)

        flash(
            "No fue posible completar la confirmación. "
            "El enlace puede haber vencido o no corresponder "
            "a esta sesión. Solicita uno nuevo e inténtalo otra vez.",
            "error"
        )

        return redirect(url_for("login"))


# =====================================================
# 12. REDIRECCIÓN SEGÚN EL ROL
# =====================================================

@app.route("/destino")
@login_requerido
def destino_usuario():
    if g.rol in ("propietario", "administrador"):
        return redirect(url_for("admin_dashboard"))

    if g.rol == "inventario":
        return redirect(url_for("admin_inventario"))

    if g.rol == "contabilidad":
        return redirect(url_for("admin_contabilidad"))

    if g.rol == "nomina":
        return redirect(url_for("admin_nomina"))

    if g.rol == "asesor":
        return redirect(url_for("personalizar"))

    return redirect(url_for("perfil_cliente"))


# =====================================================
# 13. CERRAR SESIÓN
# =====================================================

@app.route("/logout")
def logout():
    access_token = session.get("access_token")
    refresh_token = session.get("refresh_token")

    try:
        if access_token and refresh_token:
            cliente = crear_cliente()

            cliente.auth.set_session(
                access_token,
                refresh_token
            )

            cliente.auth.sign_out()

    except Exception as error:
        print("ERROR AL CERRAR SESIÓN:")
        print(repr(error))

    session.clear()

    flash(
        "Has cerrado sesión correctamente.",
        "success"
    )

    return redirect(url_for("login"))


# =====================================================
# 14. MÓDULO DE CLIENTES
# =====================================================

@app.route("/cliente/perfil")
@login_requerido
def perfil_cliente():
    return render_template("clientes/perfil.html")


@app.route("/personalizar", methods=["GET", "POST"])
@login_requerido
def personalizar():
    return render_template("clientes/personalizar.html")


# =====================================================
# 15. MÓDULO ADMINISTRATIVO
# =====================================================

@app.route("/admin")
@requerir_roles("propietario", "administrador")
def admin_dashboard():
    return render_template("admin/dashboard.html")


@app.route("/admin/inventario")
@requerir_permiso("inventario.gestionar")
def admin_inventario():
    return render_template("admin/inventario.html")


@app.route("/admin/contabilidad")
@requerir_permiso("contabilidad.gestionar")
def admin_contabilidad():
    return render_template("admin/contabilidad.html")


@app.route("/admin/nomina")
@requerir_permiso("nomina.gestionar")
def admin_nomina():
    return render_template("admin/nomina.html")


@app.route("/admin/promociones")
@requerir_permiso("promociones.gestionar")
def admin_promociones():
    return render_template(
        "admin/gestionar_promo.html",
        promo_actual=obtener_promocion_del_dia()
    )


# =====================================================
# 16. GESTIÓN PRIVADA DE EMPLEADOS
# =====================================================

@app.route("/admin/usuarios", methods=["GET", "POST"])
@login_requerido
def admin_usuarios():
    if g.rol != "propietario":
        flash(
            "Solo el propietario puede administrar usuarios.",
            "error"
        )
        return redirect(url_for("index"))

    if request.method == "POST":
        if not validar_token_csrf():
            flash(
                "La solicitud no pudo validarse. "
                "Actualiza la página e inténtalo nuevamente.",
                "error"
            )
            return redirect(url_for("admin_usuarios"))

        nombre = (
            request.form.get("nombre") or ""
        ).strip()

        email = (
            request.form.get("email") or ""
        ).strip().lower()

        telefono = (
            request.form.get("telefono") or ""
        ).strip()

        password = request.form.get("password") or ""
        confirmar_password = (
            request.form.get("confirmar_password") or ""
        )

        if not nombre or not email or not password:
            flash("Completa los campos obligatorios.", "error")
            return redirect(url_for("admin_usuarios"))

        if len(nombre) < 3:
            flash(
                "El nombre debe tener al menos 3 caracteres.",
                "error"
            )
            return redirect(url_for("admin_usuarios"))

        if len(password) < 8:
            flash(
                "La contraseña debe tener al menos 8 caracteres.",
                "error"
            )
            return redirect(url_for("admin_usuarios"))

        if password != confirmar_password:
            flash("Las contraseñas no coinciden.", "error")
            return redirect(url_for("admin_usuarios"))

        if "@" not in email or "." not in email.split("@")[-1]:
            flash("Ingresa un correo electrónico válido.", "error")
            return redirect(url_for("admin_usuarios"))

        usuario_creado_id = None

        try:
            cliente_admin = crear_cliente_admin()

            respuesta_rol = (
                cliente_admin.table("roles")
                .select("id,nombre")
                .eq("nombre", "empleado")
                .limit(1)
                .execute()
            )

            roles_empleado = respuesta_rol.data or []

            if not roles_empleado:
                raise RuntimeError(
                    "No existe el rol base empleado en Supabase."
                )

            rol_empleado_id = roles_empleado[0]["id"]

            respuesta_auth = cliente_admin.auth.admin.create_user({
                "email": email,
                "password": password,
                "email_confirm": True,
                "user_metadata": {
                    "full_name": nombre
                }
            })

            usuario_auth = respuesta_auth.user

            if not usuario_auth:
                raise RuntimeError(
                    "Supabase no devolvió el usuario creado."
                )

            usuario_creado_id = str(usuario_auth.id)

            datos_perfil = {
                "usuario_id": usuario_creado_id,
                "nombre_completo": nombre,
                "correo": email,
                "telefono": telefono or None,
                "rol_id": rol_empleado_id,
                "activo": True,
                "updated_at": datetime.now().isoformat()
            }

            cliente_admin.table("perfiles").upsert(
                datos_perfil,
                on_conflict="usuario_id"
            ).execute()

            print("=" * 60)
            print("EMPLEADO REGISTRADO CORRECTAMENTE")
            print("ID:", usuario_creado_id)
            print("CORREO:", email)
            print("ROL: empleado")
            print("=" * 60)

            flash(
                "Empleado registrado correctamente. "
                "Ahora puedes asignarle su departamento y permisos.",
                "success"
            )

            return redirect(url_for("admin_usuarios"))

        except Exception as error:
            print("=" * 60)
            print("ERROR AL REGISTRAR EMPLEADO")
            print("TIPO:", type(error).__name__)
            print("DETALLE:", repr(error))
            print("=" * 60)

            if usuario_creado_id:
                try:
                    cliente_admin = crear_cliente_admin()
                    cliente_admin.auth.admin.delete_user(
                        usuario_creado_id
                    )

                    print(
                        "CUENTA AUTH ELIMINADA POR ERROR "
                        "AL CREAR EL PERFIL."
                    )

                except Exception as error_eliminacion:
                    print(
                        "NO SE PUDO REVERTIR LA CUENTA AUTH:",
                        repr(error_eliminacion)
                    )

            flash(
                "No fue posible registrar el empleado. "
                "Revisa la terminal para conocer el error.",
                "error"
            )

            return redirect(url_for("admin_usuarios"))

    try:
        cliente_admin = crear_cliente_admin()

        respuesta_rol = (
            cliente_admin.table("roles")
            .select("id,nombre")
            .eq("nombre", "empleado")
            .limit(1)
            .execute()
        )

        roles_empleado = respuesta_rol.data or []
        empleados = []

        if roles_empleado:
            rol_empleado_id = roles_empleado[0]["id"]

            respuesta_empleados = (
                cliente_admin.table("perfiles")
                .select(
                    "usuario_id,nombre_completo,correo,"
                    "telefono,activo,created_at"
                )
                .eq("rol_id", rol_empleado_id)
                .order("created_at", desc=True)
                .execute()
            )

            empleados = respuesta_empleados.data or []

    except Exception as error:
        print(
            "ERROR AL CONSULTAR EMPLEADOS:",
            type(error).__name__,
            repr(error)
        )

        empleados = []

        flash(
            "No fue posible cargar el listado de empleados.",
            "error"
        )

    return render_template(
        "admin/usuarios.html",
        empleados=empleados,
        csrf_token=generar_token_csrf()
    )


# =====================================================
# 17. ESTRUCTURA ORGANIZACIONAL
# =====================================================

@app.route("/admin/estructura-organizacional")
@login_requerido
def admin_estructura_organizacional():
    if g.rol not in ("propietario", "administrador"):
        flash(
            "No tienes autorización para consultar la estructura organizacional.",
            "error"
        )
        return redirect(url_for("index"))

    oficinas = []
    error_consulta = None

    try:
        access_token = session.get("access_token")

        if not access_token:
            raise RuntimeError(
                "La sesión no contiene un token de acceso válido."
            )

        cliente = crear_cliente()
        cliente.postgrest.auth(access_token)

        respuesta_oficinas = (
            cliente.table("oficinas")
            .select(
                "id,nombre,descripcion,oficina_padre_id,"
                "departamento_id,nivel_jerarquico,activo"
            )
            .order("nivel_jerarquico")
            .order("nombre")
            .execute()
        )

        oficinas_db = respuesta_oficinas.data or []

        if not oficinas_db:
            raise RuntimeError(
                "No se encontraron oficinas. "
                "Comprueba las políticas RLS de la tabla oficinas."
            )

        oficina_ids = [
            oficina["id"]
            for oficina in oficinas_db
        ]

        respuesta_asignaciones = (
            cliente.table("oficinas_cargos")
            .select(
                "oficina_id,cargo_id,es_cargo_responsable,activo"
            )
            .in_("oficina_id", oficina_ids)
            .eq("activo", True)
            .execute()
        )

        asignaciones_db = respuesta_asignaciones.data or []

        cargo_ids = list({
            asignacion["cargo_id"]
            for asignacion in asignaciones_db
        })

        cargos_por_id = {}

        if cargo_ids:
            respuesta_cargos = (
                cliente.table("cargos")
                .select("id,nombre,descripcion")
                .in_("id", cargo_ids)
                .execute()
            )

            cargos_por_id = {
                cargo["id"]: cargo
                for cargo in (respuesta_cargos.data or [])
            }

        oficinas_por_id = {
            oficina["id"]: oficina
            for oficina in oficinas_db
        }

        for oficina in oficinas_db:
            cargos_oficina = [
                asignacion
                for asignacion in asignaciones_db
                if asignacion["oficina_id"] == oficina["id"]
            ]

            oficina["total_cargos"] = len(cargos_oficina)
            oficina["cargo_responsable"] = None
            oficina["cargos"] = []

            for asignacion in cargos_oficina:
                cargo = cargos_por_id.get(
                    asignacion["cargo_id"]
                )

                if not cargo:
                    continue

                nombre_cargo = cargo["nombre"]
                oficina["cargos"].append(nombre_cargo)

                if asignacion["es_cargo_responsable"]:
                    oficina["cargo_responsable"] = nombre_cargo

            oficina["nombre_padre"] = None
            padre_id = oficina.get("oficina_padre_id")

            if padre_id:
                oficina_padre = oficinas_por_id.get(padre_id)

                if oficina_padre:
                    oficina["nombre_padre"] = oficina_padre["nombre"]

        oficinas = oficinas_db

        print("=" * 60)
        print("ESTRUCTURA ORGANIZACIONAL CONSULTADA")
        print("OFICINAS:", len(oficinas))
        print("ASIGNACIONES DE CARGOS:", len(asignaciones_db))
        print("CARGOS DIFERENTES:", len(cargos_por_id))
        print("=" * 60)

    except Exception as error:
        error_consulta = (
            "No fue posible consultar toda la estructura organizacional."
        )

        print("=" * 60)
        print("ERROR EN ESTRUCTURA ORGANIZACIONAL")
        print("TIPO:", type(error).__name__)
        print("DETALLE:", repr(error))
        print("=" * 60)

    plantilla = """
    <!DOCTYPE html>
    <html lang="es">
    <head>
        <meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1.0">
        <meta name="theme-color" content="#29251f">
        <title>Estructura Organizacional | Salomé Muebles</title>

        <style>
            * { box-sizing: border-box; }

            body {
                margin: 0;
                padding: 0;
                font-family: Arial, sans-serif;
                background: #f5f3ef;
                color: #29251f;
            }

            .contenedor {
                max-width: 1450px;
                margin: auto;
                padding: 35px 25px;
            }

            .encabezado {
                display: flex;
                justify-content: space-between;
                align-items: center;
                gap: 20px;
                flex-wrap: wrap;
                margin-bottom: 30px;
            }

            .marca {
                font-size: 13px;
                letter-spacing: 2px;
                color: #947c5b;
                font-weight: bold;
                text-transform: uppercase;
            }

            h1 { font-size: 30px; margin: 8px 0; }

            .descripcion { color: #777; font-size: 14px; }

            .volver {
                text-decoration: none;
                color: white;
                background: #29251f;
                padding: 12px 18px;
                border-radius: 8px;
                font-size: 13px;
            }

            .volver:hover { background: #514637; }

            .indicadores {
                display: grid;
                grid-template-columns: repeat(3, 1fr);
                gap: 18px;
                margin-bottom: 30px;
            }

            .indicador {
                background: white;
                padding: 22px;
                border-radius: 12px;
                border: 1px solid #e9e4dc;
                box-shadow: 0 3px 12px rgba(0,0,0,.03);
            }

            .indicador span {
                display: block;
                color: #777;
                font-size: 13px;
                margin-bottom: 12px;
            }

            .indicador strong { font-size: 29px; }

            .barra {
                display: flex;
                justify-content: space-between;
                align-items: center;
                gap: 15px;
                flex-wrap: wrap;
                margin: 30px 0 20px;
            }

            .barra h2 { font-size: 19px; margin: 0; }

            .buscador {
                width: 320px;
                max-width: 100%;
                padding: 13px 15px;
                border: 1px solid #ded8ce;
                border-radius: 8px;
                outline: none;
                background: white;
                font-size: 14px;
            }

            .buscador:focus { border-color: #947c5b; }

            .oficinas {
                display: grid;
                grid-template-columns: repeat(3, minmax(0, 1fr));
                gap: 18px;
            }

            .oficina {
                background: white;
                border: 1px solid #e9e4dc;
                border-radius: 12px;
                padding: 22px;
                transition: .2s;
            }

            .oficina:hover {
                transform: translateY(-3px);
                box-shadow: 0 8px 24px rgba(0,0,0,.07);
            }

            .oficina-superior {
                display: flex;
                justify-content: space-between;
                align-items: flex-start;
                gap: 10px;
                margin-bottom: 15px;
            }

            .numero {
                font-size: 11px;
                color: #947c5b;
                letter-spacing: 1px;
                font-weight: bold;
            }

            .estado {
                font-size: 11px;
                padding: 6px 9px;
                border-radius: 20px;
                background: #e9f5ec;
                color: #28723d;
            }

            .estado.inactivo {
                background: #fce9e7;
                color: #a33229;
            }

            .oficina h3 { font-size: 17px; margin: 0 0 10px; }

            .oficina p {
                color: #777;
                font-size: 13px;
                line-height: 1.5;
                min-height: 38px;
            }

            .datos {
                border-top: 1px solid #eee9e1;
                margin-top: 16px;
                padding-top: 15px;
            }

            .dato {
                display: flex;
                justify-content: space-between;
                gap: 10px;
                margin: 9px 0;
                font-size: 12px;
            }

            .dato span { color: #777; }
            .dato strong { text-align: right; }

            .responsable {
                margin-top: 15px;
                padding: 12px;
                border-radius: 8px;
                background: #f7f4ee;
                font-size: 12px;
            }

            .responsable span {
                display: block;
                color: #8a7759;
                margin-bottom: 5px;
            }

            .responsable strong { font-size: 13px; }

            .sin-resultados {
                display: none;
                padding: 40px;
                text-align: center;
                background: white;
                border-radius: 12px;
                color: #777;
            }

            .error {
                padding: 18px;
                background: #fff0ed;
                color: #9c352d;
                border: 1px solid #f2d0ca;
                border-radius: 9px;
                margin-bottom: 20px;
            }

            .pie {
                text-align: center;
                color: #999;
                font-size: 12px;
                margin-top: 40px;
            }

            @media(max-width: 1000px) {
                .oficinas {
                    grid-template-columns: repeat(2, minmax(0, 1fr));
                }
            }

            @media(max-width: 650px) {
                .contenedor { padding: 22px 15px; }
                .indicadores { grid-template-columns: 1fr; }
                .oficinas { grid-template-columns: 1fr; }
                h1 { font-size: 24px; }
                .buscador { width: 100%; }
            }
        </style>
    </head>

    <body>
        <main class="contenedor">
            <header class="encabezado">
                <div>
                    <div class="marca">Salomé Muebles</div>
                    <h1>Estructura Organizacional</h1>
                    <div class="descripcion">
                        Administración de oficinas, jerarquías y cargos de la empresa.
                    </div>
                </div>

                <a href="{{ url_for('admin_dashboard') }}" class="volver">
                    Volver al panel
                </a>
            </header>

            {% if error_consulta %}
                <div class="error">
                    {{ error_consulta }}
                    Revisa la terminal de Flask y las políticas RLS de Supabase.
                </div>
            {% endif %}

            <section class="indicadores">
                <div class="indicador">
                    <span>Oficinas consultadas</span>
                    <strong>{{ oficinas|length }}</strong>
                </div>

                <div class="indicador">
                    <span>Cargos asociados</span>
                    <strong>{{ total_cargos }}</strong>
                </div>

                <div class="indicador">
                    <span>Oficinas activas</span>
                    <strong>{{ oficinas_activas }}</strong>
                </div>
            </section>

            <section>
                <div class="barra">
                    <h2>Directorio de oficinas</h2>

                    <input
                        type="search"
                        id="buscadorOficinas"
                        class="buscador"
                        placeholder="Buscar oficina o cargo..."
                    >
                </div>

                <div class="oficinas" id="listaOficinas">
                    {% for oficina in oficinas %}
                    <article
                        class="oficina"
                        data-busqueda="{{ oficina.nombre|lower }} {{ (oficina.cargo_responsable or '')|lower }} {{ (oficina.descripcion or '')|lower }}"
                    >
                        <div class="oficina-superior">
                            <span class="numero">
                                OFICINA {{ "%02d"|format(loop.index) }}
                            </span>

                            {% if oficina.activo %}
                                <span class="estado">Activa</span>
                            {% else %}
                                <span class="estado inactivo">Inactiva</span>
                            {% endif %}
                        </div>

                        <h3>{{ oficina.nombre }}</h3>

                        <p>
                            {{ oficina.descripcion or "Sin descripción registrada." }}
                        </p>

                        <div class="datos">
                            <div class="dato">
                                <span>Nivel jerárquico</span>
                                <strong>{{ oficina.nivel_jerarquico }}</strong>
                            </div>

                            <div class="dato">
                                <span>Oficina superior</span>
                                <strong>{{ oficina.nombre_padre or "Dirección principal" }}</strong>
                            </div>

                            <div class="dato">
                                <span>Cargos configurados</span>
                                <strong>{{ oficina.total_cargos }}</strong>
                            </div>
                        </div>

                        <div class="responsable">
                            <span>Cargo responsable</span>
                            <strong>
                                {{ oficina.cargo_responsable or "Pendiente de configurar" }}
                            </strong>
                        </div>
                    </article>
                    {% endfor %}
                </div>

                <div class="sin-resultados" id="sinResultados">
                    No se encontraron oficinas con esa búsqueda.
                </div>
            </section>

            <footer class="pie">
                Salomé Muebles · Administración empresarial
            </footer>
        </main>

        <script>
            const buscador = document.getElementById("buscadorOficinas");
            const tarjetas = document.querySelectorAll(".oficina");
            const sinResultados = document.getElementById("sinResultados");

            buscador.addEventListener("input", function () {
                const texto = this.value.toLowerCase().trim();
                let visibles = 0;

                tarjetas.forEach(function (tarjeta) {
                    const contenido = tarjeta.dataset.busqueda || "";
                    const coincide = contenido.includes(texto);

                    tarjeta.style.display = coincide ? "" : "none";

                    if (coincide) visibles++;
                });

                sinResultados.style.display =
                    visibles === 0 ? "block" : "none";
            });
        </script>
    </body>
    </html>
    """

    total_cargos = sum(
        oficina.get("total_cargos", 0)
        for oficina in oficinas
    )

    oficinas_activas = sum(
        1
        for oficina in oficinas
        if oficina.get("activo")
    )

    return render_template_string(
        plantilla,
        oficinas=oficinas,
        total_cargos=total_cargos,
        oficinas_activas=oficinas_activas,
        error_consulta=error_consulta
    )


# =====================================================
# 18. MANEJO DE ERRORES
# =====================================================

@app.errorhandler(404)
def pagina_no_encontrada(error):
    return "Página no encontrada.", 404


@app.errorhandler(500)
def error_servidor(error):
    print(
        "ERROR INTERNO DEL SERVIDOR:",
        repr(error)
    )

    return "Ocurrió un error interno en Salomé Muebles.", 500


# =====================================================
# 19. INICIAR SERVIDOR
# =====================================================

if __name__ == "__main__":
    app.run(
        host="0.0.0.0",
        port=5000,
        debug=True
    )