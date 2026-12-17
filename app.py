import os
import secrets
import hmac
import re
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation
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
    g,
    jsonify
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
SUPABASE_STORAGE_BUCKET = (os.getenv("SUPABASE_STORAGE_BUCKET") or "productos").strip()

if not SUPABASE_URL or not SUPABASE_KEY:
    raise RuntimeError(
        "Faltan SUPABASE_URL o SUPABASE_KEY en el archivo .env"
    )

_cookie_secure_env = (os.getenv("SESSION_COOKIE_SECURE") or "false").strip().lower() in ("1", "true", "yes", "on")

app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=_cookie_secure_env,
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


def crear_cliente_usuario():
    """
    Crea un cliente Supabase asociado al JWT del usuario autenticado.
    Las políticas RLS se encargan de limitar sus operaciones.
    """

    access_token = session.get("access_token")

    if not access_token:
        raise RuntimeError(
            "No existe un token de acceso para el usuario."
        )

    cliente = crear_cliente()
    cliente.postgrest.auth(access_token)

    return cliente


def generar_token_csrf():
    if not session.get("csrf_token"):
        session["csrf_token"] = secrets.token_urlsafe(32)

    return session["csrf_token"]


def validar_token_csrf():
    token_sesion = session.get("csrf_token", "")
    token_formulario = (
        request.form.get("csrf_token", "")
        or request.headers.get("X-CSRF-Token", "")
    )

    if not token_formulario and request.is_json:
        datos_json = request.get_json(silent=True) or {}
        token_formulario = datos_json.get("csrf_token", "")

    return bool(
        token_sesion
        and token_formulario
        and hmac.compare_digest(str(token_sesion), str(token_formulario))
    )


app.jinja_env.globals.setdefault("csrf_token", generar_token_csrf)


# =====================================================
# 2.1. S-01 | VALIDACIÓN DE NOMBRE Y CONTRASEÑA
# =====================================================

def validar_nombre_cliente(nombre):
    """
    Valida el nombre completo del cliente.

    Permite letras Unicode, tildes, espacios,
    guiones y apóstrofes.
    """

    nombre = " ".join((nombre or "").split())

    if len(nombre) < 3:
        return (
            False,
            nombre,
            "El nombre debe tener al menos 3 caracteres."
        )

    if len(nombre) > 100:
        return (
            False,
            nombre,
            "El nombre no puede superar los 100 caracteres."
        )

    patron = r"[^\W\d_]+(?:[ '\u2019-][^\W\d_]+)*"

    if not re.fullmatch(patron, nombre, flags=re.UNICODE):
        return (
            False,
            nombre,
            "El nombre solo puede contener letras, tildes, "
            "espacios, guiones y apóstrofes."
        )

    return True, nombre, None


def validar_password_cliente(password):
    """
    Política S-01 para las contraseñas del registro público.

    Requisitos:
- Mínimo 8 caracteres.
- Máximo 128 caracteres.
- Una letra mayúscula.
- Una letra minúscula.
- Un número.
- Un carácter especial.
- No permitir espacios.
    """

    if len(password) < 8:
        return (
            False,
            "La contraseña debe tener al menos 8 caracteres."
        )

    if len(password) > 128:
        return (
            False,
            "La contraseña no puede superar los 128 caracteres."
        )

    if re.search(r"\s", password):
        return (
            False,
            "La contraseña no puede contener espacios."
        )

    if not re.search(r"[A-Z]", password):
        return (
            False,
            "La contraseña debe incluir al menos una mayúscula."
        )

    if not re.search(r"[a-z]", password):
        return (
            False,
            "La contraseña debe incluir al menos una minúscula."
        )

    if not re.search(r"\d", password):
        return (
            False,
            "La contraseña debe incluir al menos un número."
        )

    if not re.search(
        r"[!@#$%^&*()_+\-=\[\]{};':\"\\|,.<>/?`~]",
        password
    ):
        return (
            False,
            "La contraseña debe incluir al menos un carácter especial."
        )

    return True, None


# =====================================================
# 2.2. AUDITORÍA Y ACCESO ORGANIZACIONAL
# =====================================================

def registrar_auditoria(
    modulo,
    accion,
    entidad=None,
    entidad_id=None,
    oficina_id=None,
    area_id=None,
    descripcion=None,
    detalles=None
):
    """
    Registra eventos relevantes en la tabla auditoria_sistema si existe.
    No interrumpe la operación principal si la tabla aún no fue migrada.
    """
    try:
        cliente_admin = crear_cliente_admin()
        actor_id = (
            session.get("usuario_id")
            or (g.usuario.get("usuario_id") if getattr(g, "usuario", None) else None)
        )
        actor_rol = getattr(g, "rol", None)
        payload = {
            "usuario_id": actor_id,
            "rol": actor_rol,
            "modulo": str(modulo or "general"),
            "accion": str(accion or "evento"),
            "entidad": str(entidad) if entidad else None,
            "entidad_id": str(entidad_id) if entidad_id is not None else None,
            "oficina_id": oficina_id or None,
            "area_id": area_id or None,
            "descripcion": descripcion or "",
            "detalles": detalles or {},
            "ip": request.remote_addr if request else None,
            "creado_en": datetime.now().isoformat()
        }
        cliente_admin.table("auditoria_sistema").insert(payload).execute()
    except Exception as error_auditoria:
        print("AVISO AUDITORÍA:", type(error_auditoria).__name__, repr(error_auditoria))


def tiene_acceso_oficina(oficina_id):
    """Verifica si el usuario actual tiene control global o asignación activa a la oficina."""
    if not getattr(g, "usuario", None):
        return False
    if getattr(g, "rol", None) == "propietario":
        return True
    if not oficina_id:
        return False
    asignaciones = getattr(g, "asignaciones_oficina", None) or []
    return any(str(a.get("oficina_id")) == str(oficina_id) for a in asignaciones)


def _obtener_areas_asignadas_usuario(cliente_admin, usuario_id):
    """Devuelve los IDs de áreas activas asignadas al usuario (None si es propietario)."""
    if getattr(g, "rol", None) == "propietario":
        return None
    try:
        r_areas = (
            cliente_admin.table("asignaciones_areas")
            .select("area_id")
            .eq("usuario_id", usuario_id)
            .eq("activo", True)
            .execute()
        )
        return {str(x.get("area_id")) for x in (r_areas.data or []) if x.get("area_id")}
    except Exception:
        return set()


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
            "imagen_url,video_url,animacion_url,galeria,"
            "materiales,acabados,colores,medidas,peso,"
            "caracteristicas,referencia,stock,destacado,"
            "publicado,activo,orden"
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

        producto["imagen"] = producto.get("imagen_url") or ""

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

        producto["descripcion"] = (
            producto.get("descripcion_corta")
            or producto.get("descripcion")
            or "Descubre los detalles de este diseño."
        )

    return productos, categorias


# =====================================================
# 4.1. U-02 | FUNCIONES DE FAVORITOS
# =====================================================

def obtener_favoritos_ids(usuario_id=None):
    """
    Devuelve los IDs de productos favoritos del usuario autenticado.

    La consulta utiliza el JWT de la sesión y RLS.
    No utiliza SERVICE_ROLE.
    """

    if not g.usuario or g.rol != "cliente":
        return set()

    usuario_sesion = str(session.get("usuario_id") or "")

    if not usuario_sesion:
        return set()

    if usuario_id and str(usuario_id) != usuario_sesion:
        return set()

    try:
        cliente = crear_cliente_usuario()

        respuesta = (
            cliente.table("favoritos")
            .select("producto_id")
            .eq("usuario_id", usuario_sesion)
            .execute()
        )

        return {
            int(item["producto_id"])
            for item in (respuesta.data or [])
        }

    except Exception as error:
        print("=" * 60)
        print("U-02 - ERROR AL CONSULTAR IDS DE FAVORITOS")
        print("TIPO:", type(error).__name__)
        print("DETALLE:", repr(error))
        print("=" * 60)

        return set()


def obtener_productos_favoritos():
    """
    Recupera los productos guardados por el cliente.
    Solo devuelve productos que continúan activos y publicados.
    """

    favoritos_ids = obtener_favoritos_ids()

    if not favoritos_ids:
        return []

    productos, categorias = obtener_catalogo_publico()

    productos_favoritos = [
        producto
        for producto in productos
        if int(producto["id"]) in favoritos_ids
    ]

    return productos_favoritos


def obtener_destino_favoritos(origen, producto_id=None):
    """
    Solo permite redirigir a páginas internas conocidas.
    Evita redirecciones externas enviadas desde formularios.
    """

    if origen == "favoritos":
        return redirect(url_for("favoritos_cliente"))

    if origen == "producto" and producto_id:
        try:
            return redirect(url_for("producto", id=int(producto_id)))
        except (TypeError, ValueError):
            pass

    return redirect(url_for("catalogo"))


def validar_producto_favorito(cliente, producto_id):
    """
    Comprueba que el producto exista y esté activo y publicado.
    """

    respuesta = (
        cliente.table("productos")
        .select("id")
        .eq("id", producto_id)
        .eq("activo", True)
        .eq("publicado", True)
        .limit(1)
        .execute()
    )

    return bool(respuesta.data)


# =====================================================
# 5. CARGAR USUARIO, PERFIL, ROL Y PERMISOS
# =====================================================

@app.before_request
def cargar_usuario():
    g.usuario = None
    g.permisos = set()
    g.rol = None
    g.salome_welcome_name = None
    g.asignaciones_oficina = []
    g.es_personal = False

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

        # -------------------------------------------------
        # INTEGRACIÓN ORGANIZACIONAL: OFICINAS Y CARGOS
        # -------------------------------------------------
        asignaciones_oficina = []
        try:
            respuesta_asignaciones_oficina = (
                cliente.table("asignaciones_oficinas")
                .select("id,oficina_id,cargo_id,es_principal,fecha_inicio,fecha_fin,activo")
                .eq("usuario_id", usuario_id)
                .eq("activo", True)
                .execute()
            )
            asignaciones_db = respuesta_asignaciones_oficina.data or []
            oficina_ids = list({a.get("oficina_id") for a in asignaciones_db if a.get("oficina_id")})
            cargo_ids = list({a.get("cargo_id") for a in asignaciones_db if a.get("cargo_id")})

            oficinas_por_id = {}
            cargos_por_id = {}
            if oficina_ids:
                r_oficinas = (
                    cliente.table("oficinas")
                    .select("id,nombre,descripcion,activo")
                    .in_("id", oficina_ids)
                    .eq("activo", True)
                    .execute()
                )
                oficinas_por_id = {str(x["id"]): x for x in (r_oficinas.data or [])}
            if cargo_ids:
                r_cargos = (
                    cliente.table("cargos")
                    .select("id,nombre,descripcion,nivel_jerarquico")
                    .in_("id", cargo_ids)
                    .eq("activo", True)
                    .execute()
                )
                cargos_por_id = {str(x["id"]): x for x in (r_cargos.data or [])}

            for asignacion in asignaciones_db:
                oficina = oficinas_por_id.get(str(asignacion.get("oficina_id")))
                if not oficina:
                    continue
                cargo = cargos_por_id.get(str(asignacion.get("cargo_id"))) if asignacion.get("cargo_id") else None
                item = {
                    "asignacion_id": asignacion.get("id"),
                    "oficina_id": asignacion.get("oficina_id"),
                    "oficina": oficina.get("nombre", "Oficina"),
                    "descripcion_oficina": oficina.get("descripcion") or "",
                    "cargo_id": asignacion.get("cargo_id"),
                    "cargo": cargo.get("nombre") if cargo else "Sin cargo asignado",
                    "es_principal": bool(asignacion.get("es_principal")),
                    "fecha_inicio": asignacion.get("fecha_inicio"),
                    "fecha_fin": asignacion.get("fecha_fin")
                }
                asignaciones_oficina.append(item)

                if cargo:
                    try:
                        r_perm_cargo = (
                            cliente.table("cargos_permisos")
                            .select("permiso_id")
                            .eq("oficina_id", asignacion["oficina_id"])
                            .eq("cargo_id", asignacion["cargo_id"])
                            .eq("activo", True)
                            .execute()
                        )
                        ids_perm_cargo = [x["permiso_id"] for x in (r_perm_cargo.data or [])]
                        if ids_perm_cargo:
                            r_codigos = (
                                cliente.table("permisos")
                                .select("codigo")
                                .in_("id", ids_perm_cargo)
                                .execute()
                            )
                            permisos.update(x["codigo"] for x in (r_codigos.data or []))
                    except Exception as error_perm_cargo:
                        print("AVISO: no se pudieron cargar permisos del cargo:", repr(error_perm_cargo))

                    try:
                        r_perm_dep = (
                            cliente.table("cargos_permisos_departamento")
                            .select("permiso_departamento_id")
                            .eq("oficina_id", asignacion["oficina_id"])
                            .eq("cargo_id", asignacion["cargo_id"])
                            .eq("activo", True)
                            .execute()
                        )
                        ids_perm_dep = [x["permiso_departamento_id"] for x in (r_perm_dep.data or [])]
                        if ids_perm_dep:
                            r_codigos_dep = (
                                cliente.table("permisos_departamento")
                                .select("codigo")
                                .in_("id", ids_perm_dep)
                                .eq("activo", True)
                                .execute()
                            )
                            permisos.update(x["codigo"] for x in (r_codigos_dep.data or []))
                    except Exception as error_perm_dep:
                        print("AVISO: no se pudieron cargar permisos departamentales del cargo:", repr(error_perm_dep))

        except Exception as error_asignaciones:
            print("AVISO: no se pudieron cargar asignaciones organizacionales:", repr(error_asignaciones))

        g.usuario = perfil
        g.rol = rol
        g.permisos = permisos
        g.asignaciones_oficina = asignaciones_oficina
        g.es_personal = rol != "cliente"

        if request.endpoint != "destino_usuario":
            bienvenida_pendiente = session.pop(
                "salome_welcome_pending",
                False
            )

            if bienvenida_pendiente and rol == "cliente":
                g.salome_welcome_name = (
                    perfil.get("nombre_completo") or ""
                ).strip()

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
        g.asignaciones_oficina = []
        g.es_personal = False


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

            if (
                g.rol != "propietario"
                and not (g.rol == "catalogo" and permiso in ("inventario.gestionar", "catalogo.gestionar"))
                and permiso not in g.permisos
            ):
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
        favoritos_ids = obtener_favoritos_ids()

        print("=" * 60)
        print("CATÁLOGO CARGADO DESDE SUPABASE")
        print("CATEGORÍAS ACTIVAS:", len(categorias))
        print("PRODUCTOS PUBLICADOS:", len(productos))
        print("FAVORITOS DEL CLIENTE:", len(favoritos_ids))
        print("=" * 60)

        return render_template(
            "catalogo.html",
            productos=productos,
            categorias=categorias,
            favoritos_ids=favoritos_ids,
            csrf_token=generar_token_csrf() if g.usuario else None,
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
            favoritos_ids=set(),
            csrf_token=generar_token_csrf() if g.usuario else None,
            error_catalogo=True
        )


def _valor_detalle_producto(producto, *claves):
    """Busca un dato técnico en los campos directos o JSON del producto."""
    for clave in claves:
        valor = producto.get(clave)
        if valor not in (None, "", [], {}):
            return valor

    caracteristicas = producto.get("caracteristicas") or {}
    if isinstance(caracteristicas, dict):
        for clave in claves:
            valor = caracteristicas.get(clave)
            if valor not in (None, "", [], {}):
                return valor

    if isinstance(caracteristicas, list):
        claves_busqueda = {str(clave).strip().lower() for clave in claves}
        for elemento in caracteristicas:
            if not isinstance(elemento, dict):
                continue
            nombre = str(
                elemento.get("nombre")
                or elemento.get("clave")
                or elemento.get("campo")
                or elemento.get("titulo")
                or ""
            ).strip().lower()
            if nombre in claves_busqueda:
                valor = (
                    elemento.get("valor")
                    or elemento.get("descripcion")
                    or elemento.get("contenido")
                )
                if valor not in (None, "", [], {}):
                    return valor

    return None


def _texto_detalle_producto(valor, predeterminado="Por especificar"):
    """Convierte listas y objetos JSON en texto legible para la ficha."""
    if valor in (None, "", [], {}):
        return predeterminado

    if isinstance(valor, dict):
        partes = []
        for clave, dato in valor.items():
            if dato not in (None, "", [], {}):
                partes.append(f"{clave}: {dato}")
        return ", ".join(partes) if partes else predeterminado

    if isinstance(valor, list):
        partes = []
        for elemento in valor:
            if isinstance(elemento, dict):
                dato = (
                    elemento.get("nombre")
                    or elemento.get("valor")
                    or elemento.get("descripcion")
                    or elemento.get("url")
                )
                if dato:
                    partes.append(str(dato))
            elif elemento not in (None, ""):
                partes.append(str(elemento))
        return ", ".join(partes) if partes else predeterminado

    return str(valor)


@app.route("/producto/<int:id>")
def producto(id):
    try:
        productos, _ = obtener_catalogo_publico()
        producto_actual = next(
            (item for item in productos if str(item.get("id")) == str(id)),
            None
        )

        if not producto_actual:
            flash("El producto no está disponible o ya no se encuentra publicado.", "error")
            return redirect(url_for("catalogo"))

        galeria = producto_actual.get("galeria") or []
        if not isinstance(galeria, list):
            galeria = [galeria] if galeria else []
        if not galeria and producto_actual.get("imagen"):
            galeria = [producto_actual["imagen"]]
        producto_actual["imagenes"] = galeria

        medidas = producto_actual.get("medidas") or {}
        if not isinstance(medidas, dict):
            medidas = {}

        material = _valor_detalle_producto(producto_actual, "material")
        if material is None:
            material = producto_actual.get("materiales")

        acabado = _valor_detalle_producto(producto_actual, "acabado")
        if acabado is None:
            acabado = producto_actual.get("acabados")

        producto_actual["material"] = _texto_detalle_producto(material)
        producto_actual["estructura"] = _texto_detalle_producto(
            _valor_detalle_producto(producto_actual, "estructura")
        )
        producto_actual["alto"] = _texto_detalle_producto(
            _valor_detalle_producto(producto_actual, "alto", "altura")
            or medidas.get("alto")
            or medidas.get("altura")
        )
        producto_actual["ancho"] = _texto_detalle_producto(
            _valor_detalle_producto(producto_actual, "ancho")
            or medidas.get("ancho")
        )
        producto_actual["profundidad"] = _texto_detalle_producto(
            _valor_detalle_producto(producto_actual, "profundidad", "fondo")
            or medidas.get("profundidad")
            or medidas.get("fondo")
        )
        producto_actual["peso"] = _texto_detalle_producto(
            _valor_detalle_producto(producto_actual, "peso")
        )
        producto_actual["acabado"] = _texto_detalle_producto(acabado)
        producto_actual["garantia"] = _texto_detalle_producto(
            _valor_detalle_producto(producto_actual, "garantia", "garantía")
        )
        producto_actual["cuidados"] = _texto_detalle_producto(
            _valor_detalle_producto(producto_actual, "cuidados", "cuidado"),
            "Consultar recomendaciones"
        )

        favoritos_ids = obtener_favoritos_ids()
        es_favorito = id in favoritos_ids

        return render_template(
            "producto.html",
            producto=producto_actual,
            producto_id=id,
            es_favorito=es_favorito,
            csrf_token=generar_token_csrf() if g.usuario and g.rol == "cliente" else None
        )

    except Exception as error:
        print("=" * 60)
        print("ERROR AL CARGAR EL DETALLE DEL PRODUCTO")
        print("TIPO:", type(error).__name__)
        print("DETALLE:", repr(error))
        print("=" * 60)
        flash("No fue posible cargar la información de este producto. Inténtalo nuevamente.", "error")
        return redirect(url_for("catalogo"))


@app.route("/carrito")
def carrito():
    return render_template("carrito.html")


# =====================================================
# 7.1. CARRITO PERSISTENTE DEL CLIENTE | SUPABASE
# =====================================================

def respuesta_error_carrito(mensaje, codigo=400):
    """Devuelve errores de la API del carrito en formato JSON."""
    return jsonify({"ok": False, "error": mensaje}), codigo


def obtener_o_crear_carrito_usuario(cliente, usuario_id):
    """
    Recupera el carrito activo del usuario o crea uno si todavía no existe.
    La operación utiliza el JWT del cliente y está protegida por RLS.
    """
    consulta = (
        cliente.table("carritos")
        .select("id,usuario_id,estado")
        .eq("usuario_id", usuario_id)
        .limit(1)
        .execute()
    )

    carritos_usuario = consulta.data or []
    if carritos_usuario:
        carrito_existente = carritos_usuario[0]
        if carrito_existente.get("estado") != "activo":
            actualizado = (
                cliente.table("carritos")
                .update({
                    "estado": "activo",
                    "actualizado_en": datetime.now().isoformat()
                })
                .eq("id", carrito_existente["id"])
                .execute()
            )
            if actualizado.data:
                return actualizado.data[0]
            carrito_existente["estado"] = "activo"
        return carrito_existente

    try:
        creado = (
            cliente.table("carritos")
            .insert({
                "usuario_id": usuario_id,
                "estado": "activo"
            })
            .execute()
        )

        if creado.data:
            return creado.data[0]

    except Exception:
        consulta = (
            cliente.table("carritos")
            .select("id,usuario_id,estado")
            .eq("usuario_id", usuario_id)
            .limit(1)
            .execute()
        )

        carritos_usuario = consulta.data or []
        if carritos_usuario:
            return carritos_usuario[0]
        raise

    raise RuntimeError("Supabase no devolvió el carrito creado.")


def obtener_imagen_producto_carrito(producto):
    """Obtiene la imagen principal usando los campos reales del producto."""
    imagen = producto.get("imagen_url") or ""
    if imagen:
        return imagen

    galeria = producto.get("galeria") or []
    if isinstance(galeria, list) and galeria:
        primera = galeria[0]
        if isinstance(primera, str):
            return primera
        if isinstance(primera, dict):
            return primera.get("url") or primera.get("imagen_url") or ""

    return ""


def serializar_items_carrito(cliente, carrito_id):
    """
    Construye los artículos del carrito con información vigente de productos.
    Nombre, referencia, precio e imagen se consultan en productos;
    no se confía en los valores enviados por el navegador.
    """
    respuesta_items = (
        cliente.table("carrito_items")
        .select("id,carrito_id,producto_id,cantidad,acabado,material,color")
        .eq("carrito_id", carrito_id)
        .execute()
    )

    items_db = respuesta_items.data or []
    if not items_db:
        return []

    producto_ids = list({
        int(item["producto_id"])
        for item in items_db
    })

    respuesta_productos = (
        cliente.table("productos")
        .select(
            "id,nombre,referencia,precio,imagen_url,galeria,"
            "stock,activo,publicado"
        )
        .in_("id", producto_ids)
        .eq("activo", True)
        .eq("publicado", True)
        .execute()
    )

    productos_por_id = {
        int(producto["id"]): producto
        for producto in (respuesta_productos.data or [])
    }

    resultado = []
    for item in items_db:
        producto = productos_por_id.get(int(item["producto_id"]))
        if not producto:
            continue

        resultado.append({
            "item_id": str(item["id"]),
            "id": str(producto["id"]),
            "nombre": producto.get("nombre") or "Mueble Salomé",
            "referencia": producto.get("referencia") or "",
            "precio": float(producto.get("precio") or 0),
            "cantidad": int(item.get("cantidad") or 1),
            "acabado": item.get("acabado") or "",
            "material": item.get("material") or "",
            "color": item.get("color") or "",
            "imagen": obtener_imagen_producto_carrito(producto),
            "tipo": "producto",
            "stock": int(producto.get("stock") or 0)
        })

    return resultado


def obtener_contexto_api_carrito():
    """
    Comprueba sesión y rol para endpoints JSON sin redirigir a páginas HTML.
    """
    if not g.usuario:
        return None, None, respuesta_error_carrito(
            "Debes iniciar sesión para sincronizar tu carrito.",
            401
        )

    if g.rol != "cliente":
        return None, None, respuesta_error_carrito(
            "El carrito persistente está disponible únicamente para clientes.",
            403
        )

    usuario_id = str(session.get("usuario_id") or "")
    if not usuario_id:
        return None, None, respuesta_error_carrito(
            "No se pudo identificar tu sesión.",
            401
        )

    try:
        cliente = crear_cliente_usuario()
        carrito_db = obtener_o_crear_carrito_usuario(cliente, usuario_id)
        return cliente, carrito_db, None
    except Exception as error:
        print("=" * 60)
        print("ERROR AL OBTENER EL CARRITO DEL CLIENTE")
        print("TIPO:", type(error).__name__)
        print("DETALLE:", repr(error))
        print("=" * 60)
        return None, None, respuesta_error_carrito(
            "No fue posible conectar con tu carrito. Inténtalo nuevamente.",
            500
        )


@app.route("/api/carrito", methods=["GET"])
def api_obtener_carrito():
    """Consulta el carrito persistente del cliente autenticado."""
    cliente, carrito_db, error_respuesta = obtener_contexto_api_carrito()
    if error_respuesta:
        return error_respuesta

    try:
        items = serializar_items_carrito(cliente, carrito_db["id"])
        return jsonify({
            "ok": True,
            "carrito_id": str(carrito_db["id"]),
            "items": items,
            "csrf_token": generar_token_csrf()
        })
    except Exception as error:
        print("ERROR AL CONSULTAR CARRITO:", repr(error))
        return respuesta_error_carrito(
            "No fue posible consultar los productos del carrito.",
            500
        )


@app.route("/api/carrito/items", methods=["POST"])
def api_agregar_item_carrito():
    """Agrega un producto o acumula su cantidad para el cliente."""
    if not validar_token_csrf():
        return respuesta_error_carrito(
            "La solicitud no superó la validación de seguridad. Actualiza la página.",
            400
        )

    cliente, carrito_db, error_respuesta = obtener_contexto_api_carrito()
    if error_respuesta:
        return error_respuesta

    datos = request.get_json(silent=True) or {}
    producto_id = datos.get("producto_id", datos.get("id"))
    try:
        producto_id = int(producto_id)
        cantidad = int(datos.get("cantidad", 1))
    except (TypeError, ValueError):
        return respuesta_error_carrito("El producto o la cantidad no son válidos.")

    if producto_id <= 0 or cantidad < 1 or cantidad > 99:
        return respuesta_error_carrito(
            "La cantidad debe estar entre 1 y 99 y el producto debe ser válido."
        )

    acabado = str(datos.get("acabado") or "").strip()
    material = str(datos.get("material") or "").strip()
    color = str(datos.get("color") or "").strip()

    if any(len(valor) > 150 for valor in (acabado, material, color)):
        return respuesta_error_carrito(
            "Una de las opciones de personalización supera el límite permitido."
        )

    try:
        respuesta_producto = (
            cliente.table("productos")
            .select("id,stock,activo,publicado")
            .eq("id", producto_id)
            .eq("activo", True)
            .eq("publicado", True)
            .limit(1)
            .execute()
        )

        productos = respuesta_producto.data or []
        if not productos:
            return respuesta_error_carrito(
                "Este producto ya no está disponible.",
                404
            )

        stock = int(productos[0].get("stock") or 0)
        if stock <= 0:
            return respuesta_error_carrito(
                "Este producto no tiene unidades disponibles."
            )

        consulta_items = (
            cliente.table("carrito_items")
            .select("id,cantidad,acabado,material,color")
            .eq("carrito_id", carrito_db["id"])
            .eq("producto_id", producto_id)
            .execute()
        )

        existente = None
        for item in (consulta_items.data or []):
            if (
                (item.get("acabado") or "") == acabado
                and (item.get("material") or "") == material
                and (item.get("color") or "") == color
            ):
                existente = item
                break

        if existente:
            nueva_cantidad = int(existente.get("cantidad") or 0) + cantidad
            if nueva_cantidad > 99:
                return respuesta_error_carrito(
                    "La cantidad máxima permitida por configuración es 99."
                )
            if nueva_cantidad > stock:
                return respuesta_error_carrito(
                    "La cantidad solicitada supera las unidades disponibles."
                )

            cliente.table("carrito_items").update({
                "cantidad": nueva_cantidad,
                "actualizado_en": datetime.now().isoformat()
            }).eq("id", existente["id"]).eq(
                "carrito_id", carrito_db["id"]
            ).execute()
        else:
            if cantidad > stock:
                return respuesta_error_carrito(
                    "La cantidad solicitada supera las unidades disponibles."
                )

            cliente.table("carrito_items").insert({
                "carrito_id": carrito_db["id"],
                "producto_id": producto_id,
                "cantidad": cantidad,
                "acabado": acabado or None,
                "material": material or None,
                "color": color or None
            }).execute()

        items = serializar_items_carrito(cliente, carrito_db["id"])
        return jsonify({"ok": True, "items": items})

    except Exception as error:
        print("=" * 60)
        print("ERROR AL AGREGAR PRODUCTO AL CARRITO")
        print("TIPO:", type(error).__name__)
        print("DETALLE:", repr(error))
        print("=" * 60)
        return respuesta_error_carrito(
            "No fue posible guardar el producto en tu carrito.",
            500
        )


@app.route("/api/carrito/items/<uuid:item_id>", methods=["PATCH"])
def api_actualizar_item_carrito(item_id):
    """Actualiza la cantidad de un artículo perteneciente al cliente."""
    if not validar_token_csrf():
        return respuesta_error_carrito(
            "La solicitud no superó la validación de seguridad. Actualiza la página.",
            400
        )

    cliente, carrito_db, error_respuesta = obtener_contexto_api_carrito()
    if error_respuesta:
        return error_respuesta

    datos = request.get_json(silent=True) or {}
    try:
        cantidad = int(datos.get("cantidad"))
    except (TypeError, ValueError):
        return respuesta_error_carrito("La cantidad no es válida.")

    if cantidad < 1 or cantidad > 99:
        return respuesta_error_carrito(
            "La cantidad debe estar entre 1 y 99."
        )

    try:
        consulta_item = (
            cliente.table("carrito_items")
            .select("id,producto_id")
            .eq("id", str(item_id))
            .eq("carrito_id", carrito_db["id"])
            .limit(1)
            .execute()
        )
        items_encontrados = consulta_item.data or []
        if not items_encontrados:
            return respuesta_error_carrito(
                "El artículo no existe en tu carrito.",
                404
            )

        producto_id = int(items_encontrados[0]["producto_id"])
        consulta_stock = (
            cliente.table("productos")
            .select("stock,activo,publicado")
            .eq("id", producto_id)
            .eq("activo", True)
            .eq("publicado", True)
            .limit(1)
            .execute()
        )
        productos = consulta_stock.data or []
        if not productos:
            return respuesta_error_carrito(
                "Este producto ya no está disponible.",
                404
            )

        stock = int(productos[0].get("stock") or 0)
        if cantidad > stock:
            return respuesta_error_carrito(
                "La cantidad solicitada supera las unidades disponibles."
            )

        cliente.table("carrito_items").update({
            "cantidad": cantidad,
            "actualizado_en": datetime.now().isoformat()
        }).eq("id", str(item_id)).eq(
            "carrito_id", carrito_db["id"]
        ).execute()

        items = serializar_items_carrito(cliente, carrito_db["id"])
        return jsonify({"ok": True, "items": items})

    except Exception as error:
        print("ERROR AL ACTUALIZAR ARTÍCULO DEL CARRITO:", repr(error))
        return respuesta_error_carrito(
            "No fue posible actualizar la cantidad.",
            500
        )


@app.route("/api/carrito/items/<uuid:item_id>", methods=["DELETE"])
def api_eliminar_item_carrito(item_id):
    """Elimina únicamente un artículo del carrito del cliente autenticado."""
    if not validar_token_csrf():
        return respuesta_error_carrito(
            "La solicitud no superó la validación de seguridad. Actualiza la página.",
            400
        )

    cliente, carrito_db, error_respuesta = obtener_contexto_api_carrito()
    if error_respuesta:
        return error_respuesta

    try:
        cliente.table("carrito_items").delete().eq(
            "id", str(item_id)
        ).eq(
            "carrito_id", carrito_db["id"]
        ).execute()

        items = serializar_items_carrito(cliente, carrito_db["id"])
        return jsonify({"ok": True, "items": items})

    except Exception as error:
        print("ERROR AL ELIMINAR ARTÍCULO DEL CARRITO:", repr(error))
        return respuesta_error_carrito(
            "No fue posible eliminar el producto.",
            500
        )


@app.route("/api/carrito", methods=["DELETE"])
def api_vaciar_carrito():
    """Elimina todos los artículos del carrito activo del cliente."""
    if not validar_token_csrf():
        return respuesta_error_carrito(
            "La solicitud no superó la validación de seguridad. Actualiza la página.",
            400
        )

    cliente, carrito_db, error_respuesta = obtener_contexto_api_carrito()
    if error_respuesta:
        return error_respuesta

    try:
        cliente.table("carrito_items").delete().eq(
            "carrito_id", carrito_db["id"]
        ).execute()

        return jsonify({"ok": True, "items": []})

    except Exception as error:
        print("ERROR AL VACIAR CARRITO:", repr(error))
        return respuesta_error_carrito(
            "No fue posible vaciar tu carrito.",
            500
        )


@app.route("/checkout")
@login_requerido
def checkout():
    if g.rol != "cliente":
        flash("El proceso de compra está disponible para cuentas de cliente.", "error")
        return redirect(url_for("index"))

    return render_template(
        "checkout.html",
        csrf_token=generar_token_csrf()
    )


def _campo_checkout(nombre, alternativo=None, maximo=250):
    valor = request.form.get(nombre)

    if valor is None and alternativo:
        valor = request.form.get(alternativo)

    return " ".join((valor or "").strip().split())[:maximo]


def _validar_datos_checkout():
    correo = _campo_checkout("correo", "email", 254).lower()
    nombre_cliente = _campo_checkout("nombre_cliente", maximo=100)
    telefono_cliente = _campo_checkout("telefono_cliente", maximo=30)
    nombre_destinatario = _campo_checkout("nombre_destinatario", maximo=100)
    telefono_destinatario = _campo_checkout("telefono_destinatario", maximo=30)
    departamento = _campo_checkout("departamento", maximo=100)
    ciudad = _campo_checkout("ciudad", maximo=100)
    barrio = _campo_checkout("barrio", maximo=120)
    direccion = _campo_checkout("direccion", maximo=250)
    complemento = _campo_checkout("complemento", maximo=250)
    codigo_postal = _campo_checkout("codigo_postal", maximo=20)
    indicaciones = _campo_checkout("indicaciones", maximo=500)
    observaciones = _campo_checkout("observaciones", maximo=1000)
    metodo_pago = _campo_checkout("metodo_pago", maximo=30).lower()

    if not correo or not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", correo):
        raise ValueError("Ingresa un correo electrónico válido.")

    if not nombre_cliente:
        nombre_cliente = (g.usuario or {}).get("nombre_completo", "")

    if len(nombre_cliente) < 3:
        raise ValueError("Ingresa el nombre completo del cliente.")

    if not telefono_cliente or len(telefono_cliente) < 7:
        raise ValueError("Ingresa un teléfono de contacto válido.")

    if not nombre_destinatario or len(nombre_destinatario) < 3:
        raise ValueError("Ingresa el nombre de quien recibirá el pedido.")

    if not telefono_destinatario or len(telefono_destinatario) < 7:
        raise ValueError("Ingresa un teléfono válido para la entrega.")

    if not departamento or not ciudad or not direccion:
        raise ValueError("Completa departamento, ciudad y dirección de entrega.")

    metodos_permitidos = {
        "transferencia", "contraentrega", "pasarela",
        "tarjeta", "efectivo", "otro"
    }

    if metodo_pago not in metodos_permitidos:
        raise ValueError("Selecciona un método de pago válido.")

    return {
        "correo": correo,
        "nombre_cliente": nombre_cliente,
        "telefono_cliente": telefono_cliente,
        "nombre_destinatario": nombre_destinatario,
        "telefono_destinatario": telefono_destinatario,
        "departamento": departamento,
        "ciudad": ciudad,
        "barrio": barrio or None,
        "direccion": direccion,
        "complemento": complemento or None,
        "codigo_postal": codigo_postal or None,
        "indicaciones": indicaciones or None,
        "observaciones": observaciones or None,
        "metodo_pago": metodo_pago
    }


def _obtener_carrito_checkout(cliente_usuario, usuario_id):
    carrito = obtener_o_crear_carrito_usuario(cliente_usuario, usuario_id)

    respuesta_items = (
        cliente_usuario.table("carrito_items")
        .select("id,carrito_id,producto_id,cantidad,acabado,material,color")
        .eq("carrito_id", carrito["id"])
        .execute()
    )

    items = respuesta_items.data or []

    if not items:
        raise ValueError("Tu carrito está vacío. Agrega productos antes de continuar.")

    return carrito, items


def _construir_items_pedido(cliente_admin, items_carrito):
    ids_productos = sorted({int(item["producto_id"]) for item in items_carrito})

    respuesta_productos = (
        cliente_admin.table("productos")
        .select("id,nombre,referencia,precio,stock,activo,publicado")
        .in_("id", ids_productos)
        .execute()
    )

    productos = {
        int(producto["id"]): producto
        for producto in (respuesta_productos.data or [])
    }

    cantidades_por_producto = {}
    items_pedido = []
    subtotal = Decimal("0.00")

    for item in items_carrito:
        producto_id = int(item["producto_id"])
        cantidad = int(item.get("cantidad") or 0)

        if cantidad < 1 or cantidad > 99:
            raise ValueError("Hay una cantidad no válida en tu carrito.")

        producto = productos.get(producto_id)

        if not producto or not producto.get("activo") or not producto.get("publicado"):
            raise ValueError("Uno de los productos ya no está disponible. Actualiza tu carrito.")

        try:
            precio = Decimal(str(producto.get("precio", "0")))
        except (InvalidOperation, TypeError, ValueError):
            raise ValueError("No fue posible validar el precio de uno de los productos.")

        if not precio.is_finite() or precio < 0:
            raise ValueError("Uno de los productos tiene un precio no válido.")

        cantidades_por_producto[producto_id] = (
            cantidades_por_producto.get(producto_id, 0) + cantidad
        )

        subtotal_linea = precio * cantidad
        subtotal += subtotal_linea

        items_pedido.append({
            "producto_id": producto_id,
            "nombre_producto": producto.get("nombre") or "Producto Salomé",
            "referencia_producto": producto.get("referencia"),
            "cantidad": cantidad,
            "precio_unitario": str(precio.quantize(Decimal("0.01"))),
            "subtotal_item": str(subtotal_linea.quantize(Decimal("0.01"))),
            "acabado": item.get("acabado"),
            "material": item.get("material"),
            "color": item.get("color")
        })

    for producto_id, cantidad_total in cantidades_por_producto.items():
        producto = productos[producto_id]
        stock = int(producto.get("stock") or 0)

        if stock < cantidad_total:
            nombre = producto.get("nombre") or "Uno de los productos"
            raise ValueError(
                f"No hay unidades suficientes de {nombre}. "
                f"Disponibles: {stock}. Solicitadas: {cantidad_total}."
            )

    subtotal = subtotal.quantize(Decimal("0.01"))

    if subtotal <= 0:
        raise ValueError("El total del pedido debe ser mayor que cero.")

    return items_pedido, subtotal


@app.route("/checkout/procesar", methods=["POST"])
@login_requerido
def procesar_compra():
    if g.rol != "cliente":
        flash("Solo las cuentas de cliente pueden realizar compras.", "error")
        return redirect(url_for("index"))

    if not validar_token_csrf():
        flash("La sesión del formulario venció. Actualiza la página e inténtalo de nuevo.", "error")
        return redirect(url_for("checkout"))

    usuario_id = str(session.get("usuario_id") or "")

    if not usuario_id:
        flash("No fue posible identificar tu sesión. Inicia sesión nuevamente.", "error")
        return redirect(url_for("login"))

    cliente_admin = None
    direccion_id = None
    pedido_id = None
    carrito_id = None

    try:
        datos = _validar_datos_checkout()
        cliente_usuario = crear_cliente_usuario()
        carrito, items_carrito = _obtener_carrito_checkout(
            cliente_usuario,
            usuario_id
        )
        carrito_id = carrito["id"]

        cliente_admin = crear_cliente_admin()
        items_pedido, subtotal = _construir_items_pedido(
            cliente_admin,
            items_carrito
        )

        respuesta_direccion = (
            cliente_admin.table("direcciones_clientes")
            .insert({
                "usuario_id": usuario_id,
                "nombre_destinatario": datos["nombre_destinatario"],
                "telefono": datos["telefono_destinatario"],
                "direccion": datos["direccion"],
                "complemento": datos["complemento"],
                "barrio": datos["barrio"],
                "ciudad": datos["ciudad"],
                "departamento": datos["departamento"],
                "codigo_postal": datos["codigo_postal"],
                "indicaciones": datos["indicaciones"],
                "es_principal": False,
                "activa": True
            })
            .execute()
        )

        direcciones = respuesta_direccion.data or []
        if not direcciones:
            raise RuntimeError("Supabase no devolvió la dirección de entrega creada.")

        direccion_id = direcciones[0]["id"]

        costo_envio = Decimal("0.00")
        descuento = Decimal("0.00")
        total = (subtotal - descuento + costo_envio).quantize(Decimal("0.01"))

        pedido_data = {
            "usuario_id": usuario_id,
            "carrito_id": carrito_id,
            "direccion_cliente_id": direccion_id,
            "nombre_cliente": datos["nombre_cliente"],
            "correo_cliente": datos["correo"],
            "telefono_cliente": datos["telefono_cliente"],
            "nombre_destinatario": datos["nombre_destinatario"],
            "telefono_destinatario": datos["telefono_destinatario"],
            "direccion_entrega": datos["direccion"],
            "complemento_entrega": datos["complemento"],
            "barrio_entrega": datos["barrio"],
            "ciudad_entrega": datos["ciudad"],
            "departamento_entrega": datos["departamento"],
            "codigo_postal": datos["codigo_postal"],
            "indicaciones_entrega": datos["indicaciones"],
            "subtotal": str(subtotal),
            "descuento": str(descuento),
            "costo_envio": str(costo_envio),
            "total": str(total),
            "moneda": "COP",
            "estado": "pendiente_pago",
            "observaciones_cliente": datos["observaciones"],
            "observaciones_internas": (
                "Costo de envío pendiente de cotización y confirmación. "
                "No cobrar hasta comunicar al cliente el valor definitivo."
            )
        }

        respuesta_pedido = (
            cliente_admin.table("pedidos")
            .insert(pedido_data)
            .execute()
        )

        pedidos = respuesta_pedido.data or []
        if not pedidos:
            raise RuntimeError("Supabase no devolvió el pedido creado.")

        pedido = pedidos[0]
        pedido_id = pedido["id"]
        numero_pedido = pedido["numero_pedido"]

        for item_pedido in items_pedido:
            item_pedido["pedido_id"] = pedido_id

        cliente_admin.table("pedido_items").insert(items_pedido).execute()

        cliente_admin.table("pagos").insert({
            "pedido_id": pedido_id,
            "metodo_pago": datos["metodo_pago"],
            "estado": "pendiente",
            "valor": str(total),
            "referencia_pago": None,
            "proveedor_pago": None,
            "datos_adicionales": {
                "confirmacion_requerida": True,
                "costo_envio_pendiente": True,
                "nota": "El pago no ha sido confirmado. El costo de envío está pendiente de cotización."
            }
        }).execute()

        cliente_admin.table("pedido_historial").insert({
            "pedido_id": pedido_id,
            "estado_anterior": None,
            "estado_nuevo": "pendiente_pago",
            "descripcion": "Pedido creado desde el checkout. Pago pendiente de confirmación.",
            "actor_usuario_id": usuario_id,
            "detalles": {
                "origen": "checkout_web",
                "metodo_pago": datos["metodo_pago"]
            }
        }).execute()

        try:
            cliente_admin.table("carritos").update({
                "estado": "procesado",
                "actualizado_en": datetime.now().isoformat()
            }).eq("id", carrito_id).eq("usuario_id", usuario_id).execute()

            cliente_admin.table("carrito_items").delete().eq(
                "carrito_id", carrito_id
            ).execute()
        except Exception:
            app.logger.exception(
                "El pedido %s se creó, pero no se pudo limpiar el carrito.",
                numero_pedido
            )

        registrar_auditoria(
            modulo="ventas",
            accion="crear_pedido",
            entidad="pedidos",
            entidad_id=pedido_id,
            descripcion=f"Pedido {numero_pedido} creado en checkout por valor de {total} COP.",
            detalles={"numero_pedido": numero_pedido, "total": str(total)}
        )

        flash(
            "Tu pedido quedó registrado y está pendiente de pago. "
            "El costo de envío debe cotizarse y confirmarse antes de realizar el cobro.",
            "success"
        )

        return redirect(url_for("factura", orden_id=numero_pedido))

    except Exception as error:
        app.logger.exception("ERROR AL PROCESAR EL CHECKOUT: %s", error)

        if cliente_admin is not None and pedido_id:
            for tabla in ("pedido_historial", "pagos", "pedido_items"):
                try:
                    cliente_admin.table(tabla).delete().eq(
                        "pedido_id", pedido_id
                    ).execute()
                except Exception:
                    app.logger.exception(
                        "No se pudo revertir la tabla %s del pedido %s",
                        tabla,
                        pedido_id
                    )

            try:
                cliente_admin.table("pedidos").delete().eq(
                    "id", pedido_id
                ).eq("usuario_id", usuario_id).execute()
            except Exception:
                app.logger.exception("No se pudo revertir el pedido %s", pedido_id)

        if cliente_admin is not None and direccion_id:
            try:
                cliente_admin.table("direcciones_clientes").delete().eq(
                    "id", direccion_id
                ).eq("usuario_id", usuario_id).execute()
            except Exception:
                app.logger.exception("No se pudo revertir la dirección %s", direccion_id)

        if isinstance(error, (ValueError, RuntimeError)):
            flash(str(error), "error")
        else:
            flash(
                "No fue posible registrar el pedido. No se confirmó ningún pago. "
                "Inténtalo nuevamente o contacta a servicio al cliente.",
                "error"
            )

        return redirect(url_for("checkout"))


@app.route("/factura/<orden_id>")
@login_requerido
def factura(orden_id):
    if g.rol != "cliente":
        flash("No tienes autorización para consultar esta factura.", "error")
        return redirect(url_for("index"))

    usuario_id = str(session.get("usuario_id") or "")

    try:
        cliente_admin = crear_cliente_admin()

        respuesta_pedido = (
            cliente_admin.table("pedidos")
            .select("*")
            .eq("numero_pedido", orden_id)
            .eq("usuario_id", usuario_id)
            .limit(1)
            .execute()
        )

        pedidos = respuesta_pedido.data or []
        if not pedidos:
            flash("No encontramos un pedido asociado a tu cuenta.", "error")
            return redirect(url_for("index"))

        pedido = pedidos[0]

        respuesta_items = (
            cliente_admin.table("pedido_items")
            .select("*")
            .eq("pedido_id", pedido["id"])
            .order("creado_en")
            .execute()
        )

        respuesta_pagos = (
            cliente_admin.table("pagos")
            .select("*")
            .eq("pedido_id", pedido["id"])
            .order("creado_en", desc=True)
            .limit(1)
            .execute()
        )

        return render_template(
            "factura.html",
            orden_id=orden_id,
            pedido=pedido,
            items=respuesta_items.data or [],
            pago=(respuesta_pagos.data or [None])[0]
        )

    except Exception as error:
        app.logger.exception("ERROR AL CONSULTAR LA FACTURA %s: %s", orden_id, error)
        flash("No fue posible consultar la factura en este momento.", "error")
        return redirect(url_for("index"))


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
            session["salome_welcome_pending"] = True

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
        )

        nombre = " ".join(nombre.split())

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

        datos_formulario = {
            "nombre": nombre,
            "email": email,
            "telefono": telefono
        }

        if not nombre or not email or not password or not confirmar_password:
            return render_template(
                "auth/registro.html",
                error="Completa todos los campos obligatorios.",
                **datos_formulario
            )

        nombre_valido, nombre, error_nombre = validar_nombre_cliente(
            nombre
        )

        if not nombre_valido:
            return render_template(
                "auth/registro.html",
                error=error_nombre,
                **datos_formulario
            )

        datos_formulario["nombre"] = nombre

        if "@" not in email or "." not in email.split("@")[-1]:
            return render_template(
                "auth/registro.html",
                error="Ingresa un correo electrónico válido.",
                **datos_formulario
            )

        password_valido, error_password = validar_password_cliente(
            password
        )

        if not password_valido:
            return render_template(
                "auth/registro.html",
                error=error_password,
                **datos_formulario
            )

        if password != confirmar_password:
            return render_template(
                "auth/registro.html",
                error="Las contraseñas no coinciden.",
                **datos_formulario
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
                    error="No fue posible crear la cuenta.",
                    **datos_formulario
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
                ),
                **datos_formulario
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
        session["salome_welcome_pending"] = True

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
# 11.1. RECUPERACIÓN Y CAMBIO DE CONTRASEÑA
# =====================================================

@app.route("/recuperar-password", methods=["GET", "POST"])
def recuperar_password():
    if request.method == "POST":
        if not validar_token_csrf():
            flash("La solicitud no superó la validación de seguridad.", "error")
            return redirect(url_for("recuperar_password"))

        email = (request.form.get("email") or "").strip().lower()
        if not email or "@" not in email or "." not in email.split("@")[-1]:
            flash("Ingresa un correo electrónico válido.", "error")
            return redirect(url_for("recuperar_password"))

        try:
            cliente = crear_cliente()
            cliente.auth.reset_password_for_email(
                email,
                {
                    "redirect_to": url_for("restablecer_password", _external=True)
                }
            )
            flash(
                "Si el correo está registrado en Salomé Muebles, hemos enviado un enlace de recuperación.",
                "success"
            )
            return redirect(url_for("login"))
        except Exception as error:
            print("ERROR RECUPERAR PASSWORD:", type(error).__name__, repr(error))
            flash(
                "No fue posible procesar la solicitud en este momento. Inténtalo más tarde.",
                "error"
            )
            return redirect(url_for("recuperar_password"))

    plantilla_recuperar = """<!DOCTYPE html>
<html lang="es"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0"><title>Recuperar contraseña | Salomé Muebles</title>
<style>*{box-sizing:border-box}body{margin:0;background:#f5f3ef;color:#29251f;font-family:Arial,sans-serif;display:flex;min-height:100vh;align-items:center;justify-content:center;padding:20px}.caja{width:100%;max-width:440px;background:#fff;border:1px solid #e4ded5;border-radius:12px;padding:30px}h1{margin:0 0 10px;font-size:24px}p{color:#766f67;font-size:14px;line-height:1.5}label{display:block;font-size:13px;font-weight:bold;margin:16px 0 6px}input{width:100%;padding:12px;border:1px solid #d8d0c5;border-radius:8px;font-size:14px}button{width:100%;margin-top:18px;padding:13px;background:#29251f;color:#fff;border:none;border-radius:8px;font-size:14px;cursor:pointer}.msg{padding:12px;border-radius:8px;margin-bottom:14px;font-size:13px;background:#fff4df;border:1px solid #e8d5ae}.volver{display:inline-block;margin-top:16px;color:#766b5e;text-decoration:none;font-size:13px}</style></head>
<body><div class="caja"><h1>Recuperar contraseña</h1><p>Ingresa tu correo electrónico y te enviaremos instrucciones para restablecer tu acceso.</p>
{% with msgs = get_flashed_messages(with_categories=true) %}{% for cat, m in msgs %}<div class="msg">{{ m }}</div>{% endfor %}{% endwith %}
<form method="POST"><input type="hidden" name="csrf_token" value="{{ csrf_token() }}"><label for="email">Correo electrónico</label><input id="email" name="email" type="email" required placeholder="correo@ejemplo.com"><button type="submit">Enviar enlace</button></form>
<a class="volver" href="{{ url_for('login') }}">Volver a iniciar sesión</a></div></body></html>"""
    return render_template_string(plantilla_recuperar)


@app.route("/restablecer-password", methods=["GET", "POST"])
def restablecer_password():
    codigo = request.args.get("code")
    if codigo and request.method == "GET":
        try:
            cliente = crear_cliente()
            resp = cliente.auth.exchange_code_for_session({"auth_code": codigo})
            if resp.session:
                session["access_token"] = resp.session.access_token
                session["refresh_token"] = resp.session.refresh_token
                if resp.user:
                    session["usuario_id"] = str(resp.user.id)
        except Exception as error:
            print("ERROR EXCHANGE RESET:", type(error).__name__, repr(error))
            flash("El enlace de recuperación no es válido o ya expiró.", "error")
            return redirect(url_for("recuperar_password"))

    if request.method == "POST":
        if not validar_token_csrf():
            flash("La solicitud no superó la validación de seguridad.", "error")
            return redirect(url_for("restablecer_password"))

        password = request.form.get("password") or ""
        confirmar = request.form.get("confirmar_password") or ""

        valida, err_msg = validar_password_cliente(password)
        if not valida:
            flash(err_msg, "error")
            return redirect(url_for("restablecer_password"))

        if password != confirmar:
            flash("Las contraseñas no coinciden.", "error")
            return redirect(url_for("restablecer_password"))

        access_token = session.get("access_token")
        refresh_token = session.get("refresh_token")
        if not access_token:
            flash("Sesión de recuperación no encontrada. Solicita un nuevo enlace.", "error")
            return redirect(url_for("recuperar_password"))

        try:
            cliente = crear_cliente()
            if refresh_token:
                cliente.auth.set_session(access_token, refresh_token)
            else:
                cliente.postgrest.auth(access_token)
            cliente.auth.update_user({"password": password})
            flash("Contraseña actualizada correctamente. Inicia sesión con tu nueva clave.", "success")
            return redirect(url_for("login"))
        except Exception as error:
            print("ERROR UPDATE PASSWORD:", type(error).__name__, repr(error))
            flash("No fue posible actualizar la contraseña.", "error")
            return redirect(url_for("restablecer_password"))

    plantilla_reset = """<!DOCTYPE html>
<html lang="es"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0"><title>Restablecer contraseña | Salomé Muebles</title>
<style>*{box-sizing:border-box}body{margin:0;background:#f5f3ef;color:#29251f;font-family:Arial,sans-serif;display:flex;min-height:100vh;align-items:center;justify-content:center;padding:20px}.caja{width:100%;max-width:440px;background:#fff;border:1px solid #e4ded5;border-radius:12px;padding:30px}h1{margin:0 0 10px;font-size:24px}p{color:#766f67;font-size:14px;line-height:1.5}label{display:block;font-size:13px;font-weight:bold;margin:14px 0 6px}input{width:100%;padding:12px;border:1px solid #d8d0c5;border-radius:8px;font-size:14px}button{width:100%;margin-top:18px;padding:13px;background:#29251f;color:#fff;border:none;border-radius:8px;font-size:14px;cursor:pointer}.msg{padding:12px;border-radius:8px;margin-bottom:14px;font-size:13px;background:#fff4df;border:1px solid #e8d5ae}</style></head>
<body><div class="caja"><h1>Nueva contraseña</h1><p>Debe tener mínimo 8 caracteres, mayúscula, minúscula, número, carácter especial y sin espacios.</p>
{% with msgs = get_flashed_messages(with_categories=true) %}{% for cat, m in msgs %}<div class="msg">{{ m }}</div>{% endfor %}{% endwith %}
<form method="POST"><input type="hidden" name="csrf_token" value="{{ csrf_token() }}"><label for="password">Nueva contraseña</label><input id="password" name="password" type="password" required><label for="confirmar_password">Confirmar contraseña</label><input id="confirmar_password" name="confirmar_password" type="password" required><button type="submit">Guardar contraseña</button></form></div></body></html>"""
    return render_template_string(plantilla_reset)


# =====================================================
# 12. REDIRECCIÓN SEGÚN EL ROL
# =====================================================

@app.route("/destino")
@login_requerido
def destino_usuario():
    if g.rol in ("propietario", "administrador"):
        return redirect(url_for("admin_dashboard"))

    if g.rol in ("inventario", "catalogo"):
        return redirect(url_for("admin_inventario"))

    if g.rol == "contabilidad":
        return redirect(url_for("admin_contabilidad"))

    if g.rol == "nomina":
        return redirect(url_for("admin_nomina"))

    if g.rol == "asesor":
        return redirect(url_for("personalizar"))

    if g.rol == "cliente":
        return redirect(url_for("perfil_cliente"))

    return redirect(url_for("oficina_empleado"))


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
@requerir_roles("cliente")
def perfil_cliente():
    return render_template("clientes/perfil.html")


@app.route("/cliente/pedidos")
@login_requerido
@requerir_roles("cliente")
def pedidos_cliente():
    usuario_id = str(session.get("usuario_id") or "")
    pedidos = []
    try:
        cliente_admin = crear_cliente_admin()
        pedidos = (
            cliente_admin.table("pedidos")
            .select("id,numero_pedido,total,moneda,estado,creado_en")
            .eq("usuario_id", usuario_id)
            .order("creado_en", desc=True)
            .limit(30)
            .execute()
        ).data or []
    except Exception as error:
        print("ERROR AL CONSULTAR PEDIDOS DEL CLIENTE:", repr(error))
    return render_template("clientes/perfil.html", pedidos_cliente=pedidos)


@app.route("/cliente/beneficios")
@login_requerido
@requerir_roles("cliente")
def beneficios_cliente():
    flash("Beneficio activo: 10% de descuento en tu primera compra y asesoría de diseño Salomé.", "success")
    return redirect(url_for("perfil_cliente"))


@app.route("/personalizar", methods=["GET", "POST"])
@login_requerido
def personalizar():
    if request.method == "POST":
        if not validar_token_csrf():
            flash("La solicitud no superó la validación de seguridad.", "error")
            return redirect(url_for("personalizar"))

        tipo_mueble = " ".join((request.form.get("tipo_mueble") or "").strip().split())
        madera = " ".join(
            (request.form.get("madera") or request.form.get("madera_preferida") or "").strip().split()
        )
        acabado = " ".join((request.form.get("acabado") or "").strip().split())
        color = " ".join((request.form.get("color") or "").strip().split())
        presupuesto = (request.form.get("presupuesto_estimado") or "").strip()
        nombre_cliente = " ".join((request.form.get("nombre_cliente") or "").strip().split())
        telefono_cliente = " ".join((request.form.get("telefono_cliente") or "").strip().split())
        correo_cliente = " ".join((request.form.get("correo_cliente") or "").strip().split()).lower()
        ancho = (request.form.get("ancho") or "").strip()
        profundidad = (request.form.get("profundidad") or "").strip()
        alto = (request.form.get("alto") or "").strip()
        detalles = " ".join((request.form.get("detalles") or "").strip().split())
        detalle_legado = " ".join((request.form.get("detalle_personalizacion") or "").strip().split())

        partes = []
        if tipo_mueble:
            partes.append(f"Mueble: {tipo_mueble}")
        if madera:
            partes.append(f"Madera: {madera}")
        if acabado:
            partes.append(f"Acabado: {acabado}")
        if color:
            partes.append(f"Color: {color}")
        if ancho or profundidad or alto:
            partes.append(f"Medidas: {ancho}x{profundidad}x{alto} cm")
        if presupuesto:
            partes.append(f"Presupuesto: {presupuesto} COP")
        if detalles:
            partes.append(f"Detalles: {detalles}")
        if detalle_legado:
            partes.append(detalle_legado)

        resumen = " | ".join(partes).strip()
        if resumen:
            registrar_auditoria(
                modulo="personalizacion",
                accion="solicitar_personalizacion",
                descripcion=resumen[:300],
                detalles={
                    "tipo_mueble": tipo_mueble or None,
                    "madera_preferida": madera or None,
                    "acabado": acabado or None,
                    "color": color or None,
                    "presupuesto_estimado": presupuesto or None,
                    "nombre_cliente": nombre_cliente or None,
                    "telefono_cliente": telefono_cliente or None,
                    "correo_cliente": correo_cliente or None,
                    "ancho": ancho or None,
                    "profundidad": profundidad or None,
                    "alto": alto or None,
                    "detalles": detalles or None
                }
            )
            flash("Tu solicitud de cotización personalizada fue registrada.", "success")
        else:
            flash("Completa los datos de personalización antes de enviar.", "error")
        return redirect(url_for("personalizar"))

    return render_template("clientes/personalizar.html")


# =====================================================
# 14.0. ESPACIO DE TRABAJO DEL PERSONAL (24 OFICINAS)
# =====================================================

@app.route("/oficina", methods=["GET", "POST"])
@login_requerido
def oficina_empleado():
    """Muestra al empleado sus oficinas asignadas, procesos, operaciones, tareas, indicadores y auditoría."""
    if g.rol == "cliente":
        flash("Este espacio está reservado para el personal de Salomé Muebles.", "error")
        return redirect(url_for("perfil_cliente"))

    asignaciones = getattr(g, "asignaciones_oficina", []) or []

    if request.method == "POST":
        if not validar_token_csrf():
            flash("La solicitud no superó la validación de seguridad.", "error")
            return redirect(url_for("oficina_empleado"))

        accion_oficina = (request.form.get("accion_oficina") or "").strip()
        oficina_id_post = (request.form.get("oficina_id") or "").strip()

        if not tiene_acceso_oficina(oficina_id_post):
            flash("No tienes autorización para operar en la oficina seleccionada.", "error")
            return redirect(url_for("oficina_empleado"))

        try:
            cliente_admin = crear_cliente_admin()
            actor_id = str(session.get("usuario_id") or "")

            if accion_oficina == "registrar_operacion":
                titulo = " ".join((request.form.get("titulo_operacion") or "").strip().split())
                descripcion = " ".join((request.form.get("descripcion_operacion") or "").strip().split())
                proceso_id = (request.form.get("proceso_id") or "").strip() or None
                if not titulo:
                    raise ValueError("Indica el título de la operación o tarea.")

                cliente_admin.table("oficinas_operaciones").insert({
                    "oficina_id": oficina_id_post,
                    "proceso_id": proceso_id,
                    "titulo": titulo[:180],
                    "descripcion": descripcion[:1000] or None,
                    "estado": "pendiente",
                    "responsable_usuario_id": actor_id or None,
                    "creado_por": actor_id or None,
                    "creado_en": datetime.now().isoformat()
                }).execute()

                registrar_auditoria(
                    modulo="oficinas",
                    accion="registrar_operacion",
                    entidad="oficinas_operaciones",
                    oficina_id=oficina_id_post,
                    descripcion=f"Operación registrada: {titulo}",
                    detalles={"proceso_id": proceso_id}
                )
                flash("Operación registrada en la oficina.", "success")

            elif accion_oficina == "completar_operacion":
                operacion_id = (request.form.get("operacion_id") or "").strip()
                if not operacion_id:
                    raise ValueError("Operación no válida.")

                cliente_admin.table("oficinas_operaciones").update({
                    "estado": "completada",
                    "completada_por": actor_id or None,
                    "actualizado_en": datetime.now().isoformat()
                }).eq("id", operacion_id).eq("oficina_id", oficina_id_post).execute()

                registrar_auditoria(
                    modulo="oficinas",
                    accion="completar_operacion",
                    entidad="oficinas_operaciones",
                    entidad_id=operacion_id,
                    oficina_id=oficina_id_post,
                    descripcion=f"Operación {operacion_id} marcada como completada."
                )
                flash("Operación actualizada a completada.", "success")

            else:
                raise ValueError("Acción de oficina no reconocida.")

        except Exception as error:
            print("ERROR ACCIÓN OFICINA:", type(error).__name__, repr(error))
            flash(
                "No fue posible guardar la operación de oficina. Verifica la tabla oficinas_operaciones en Supabase.",
                "error"
            )

        return redirect(url_for("oficina_empleado"))

    oficinas_ids = list({str(a.get("oficina_id")) for a in asignaciones if a.get("oficina_id")})
    procesos = []
    operaciones = []
    auditoria_reciente = []
    error_oficina = None

    try:
        cliente = crear_cliente_usuario()
        cliente_admin_ref = crear_cliente_admin()
        usuario_actual_id = str(session.get("usuario_id") or "")
        areas_permitidas = _obtener_areas_asignadas_usuario(cliente_admin_ref, usuario_actual_id)
        es_supervisor_oficina = (g.rol or "").lower() in ("propietario", "administrador", "supervisor", "jefe_oficina")

        if oficinas_ids:
            respuesta_procesos = (
                cliente.table("procesos_oficina")
                .select("id,oficina_id,area_id,responsable_cargo_id,codigo,nombre,objetivo,tipo_proceso,nivel_prioridad,requiere_aprobacion,tiempo_objetivo_minutos")
                .in_("oficina_id", oficinas_ids)
                .eq("activo", True)
                .order("codigo")
                .execute()
            )
            procesos = respuesta_procesos.data or []
            cargos_asignados = {
                str(a.get("cargo_id"))
                for a in asignaciones
                if a.get("cargo_id")
            }
            procesos = [
                proceso for proceso in procesos
                if not proceso.get("responsable_cargo_id")
                or str(proceso.get("responsable_cargo_id")) in cargos_asignados
            ]

            if areas_permitidas is not None and areas_permitidas and not es_supervisor_oficina:
                procesos = [
                    proceso for proceso in procesos
                    if not proceso.get("area_id")
                    or str(proceso.get("area_id")) in areas_permitidas
                ]

            proceso_ids = [p["id"] for p in procesos]
            etapas_por_proceso = {}
            if proceso_ids:
                respuesta_etapas = (
                    cliente.table("procesos_etapas")
                    .select("id,proceso_id,orden,nombre,descripcion,requiere_evidencia,tiempo_objetivo_minutos,resultado_esperado")
                    .in_("proceso_id", proceso_ids)
                    .eq("activo", True)
                    .order("orden")
                    .execute()
                )
                for etapa in (respuesta_etapas.data or []):
                    etapas_por_proceso.setdefault(str(etapa["proceso_id"]), []).append(etapa)

            for proceso in procesos:
                proceso["etapas"] = etapas_por_proceso.get(str(proceso["id"]), [])

            try:
                r_ops = (
                    cliente.table("oficinas_operaciones")
                    .select("id,oficina_id,proceso_id,titulo,descripcion,estado,responsable_usuario_id,creado_en")
                    .in_("oficina_id", oficinas_ids)
                    .order("creado_en", desc=True)
                    .limit(40)
                    .execute()
                )
                operaciones = r_ops.data or []
                if not es_supervisor_oficina and usuario_actual_id:
                    operaciones = [
                        op for op in operaciones
                        if not op.get("responsable_usuario_id")
                        or str(op.get("responsable_usuario_id")) == usuario_actual_id
                    ]
            except Exception:
                operaciones = []

            try:
                r_aud = (
                    cliente_admin_ref.table("auditoria_sistema")
                    .select("id,oficina_id,modulo,accion,descripcion,creado_en")
                    .in_("oficina_id", oficinas_ids)
                    .order("creado_en", desc=True)
                    .limit(20)
                    .execute()
                )
                auditoria_reciente = r_aud.data or []
            except Exception:
                auditoria_reciente = []
        else:
            error_oficina = "Todavía no tienes una oficina asignada. Solicita al propietario que complete tu asignación organizacional."
    except Exception as error:
        print("ERROR AL CARGAR ESPACIO DE TRABAJO:", type(error).__name__, repr(error))
        error_oficina = "No fue posible consultar los procesos autorizados. Verifica las políticas RLS y las asignaciones en Supabase."

    tareas_pendientes = [op for op in operaciones if (op.get("estado") or "").lower() != "completada"]
    tareas_completadas = [op for op in operaciones if (op.get("estado") or "").lower() == "completada"]
    oficinas_por_id_map = {str(a.get("oficina_id")): a.get("oficina") for a in asignaciones}

    plantilla_oficina = """<!DOCTYPE html>
<html lang="es"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0"><meta name="theme-color" content="#29251f"><title>Mi oficina | Salomé Muebles</title>
<style>
*{box-sizing:border-box}body{margin:0;background:#f5f3ef;color:#29251f;font-family:Arial,sans-serif}.contenedor{max-width:1250px;margin:auto;padding:32px 22px}.encabezado{display:flex;justify-content:space-between;align-items:center;gap:16px;flex-wrap:wrap;margin-bottom:26px}.marca{letter-spacing:3px;font-size:13px}.marca strong{display:block;font-size:24px;letter-spacing:5px;margin-top:5px}.salir{color:#fff;background:#29251f;padding:11px 16px;text-decoration:none;border-radius:5px;margin-left:8px}.subtitulo{color:#766b5e;margin-top:6px}.panel{background:#fff;border:1px solid #e4ded5;border-radius:10px;padding:20px;margin:16px 0}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:14px}.tarjeta{background:#fff;border:1px solid #e4ded5;border-radius:9px;padding:17px}.etiqueta{font-size:11px;letter-spacing:1.5px;color:#927957;text-transform:uppercase}.muted{color:#766f67;line-height:1.5}.proceso{border-top:1px solid #eee7df;padding:15px 0}.etapa{margin:9px 0 9px 14px;padding-left:12px;border-left:2px solid #b69a78}.aviso{background:#fff4df;border:1px solid #e8d5ae;padding:14px;border-radius:7px}.tag{display:inline-block;background:#eee8df;padding:5px 8px;border-radius:4px;font-size:12px;margin:4px 4px 0 0}input,select,textarea{width:100%;padding:10px;border:1px solid #d8d0c5;border-radius:6px;margin-top:6px;font-family:inherit}button{background:#29251f;color:#fff;border:none;padding:10px 15px;border-radius:6px;cursor:pointer;margin-top:10px}.fila-op{display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap;border-top:1px solid #eee7df;padding:12px 0}.kpi-num{font-size:24px;font-weight:bold;margin-top:6px}
</style></head><body><main class="contenedor"><header class="encabezado"><div class="marca">SALOMÉ<strong>M U E B L E S</strong><div class="subtitulo">Oficina virtual · Espacio de trabajo del personal</div></div><div><a class="salir" href="{{ url_for('catalogo') }}">Catálogo</a>{% if g.rol in ('propietario', 'administrador') %}<a class="salir" href="{{ url_for('admin_dashboard') }}">Panel Admin</a>{% endif %}<a class="salir" href="{{ url_for('logout') }}">Cerrar sesión</a></div></header>
{% with msgs = get_flashed_messages(with_categories=true) %}{% for cat, m in msgs %}<div class="aviso" style="margin-bottom:14px">{{ m }}</div>{% endfor %}{% endwith %}
<section class="panel"><div class="etiqueta">Bienvenido(a)</div><h1>{{ g.usuario.nombre_completo or 'Colaborador' }}</h1><p class="muted">Rol de acceso: <strong>{{ g.rol }}</strong>. Este espacio presenta las oficinas, indicadores, tareas y procesos relacionados con tus asignaciones activas.</p></section>
<section class="grid" style="margin:18px 0"><div class="tarjeta"><div class="etiqueta">Oficinas asignadas</div><div class="kpi-num">{{ asignaciones|length }}</div></div><div class="tarjeta"><div class="etiqueta">Procesos activos</div><div class="kpi-num">{{ procesos|length }}</div></div><div class="tarjeta"><div class="etiqueta">Tareas pendientes</div><div class="kpi-num">{{ tareas_pendientes|length }}</div></div><div class="tarjeta"><div class="etiqueta">Operaciones completadas</div><div class="kpi-num">{{ tareas_completadas|length }}</div></div></section>
{% if asignaciones %}<h2>Mis oficinas y cargos</h2><div class="grid">{% for a in asignaciones %}<article class="tarjeta"><div class="etiqueta">{{ 'Asignación principal' if a.es_principal else 'Oficina asignada' }}</div><h3>{{ a.oficina }}</h3><p class="muted">{{ a.descripcion_oficina or 'Área de trabajo Salomé Muebles' }}</p><span class="tag">{{ a.cargo }}</span></article>{% endfor %}</div>{% else %}<div class="aviso">{{ error_oficina or 'No tienes oficinas asignadas todavía. Comunícate con el propietario.' }}</div>{% endif %}
{% if asignaciones %}<h2 style="margin-top:28px">Registrar operación / tarea de oficina</h2><section class="panel"><form method="POST"><input type="hidden" name="csrf_token" value="{{ csrf_token() }}"><input type="hidden" name="accion_oficina" value="registrar_operacion"><div class="grid"><div><label>Oficina</label><select name="oficina_id" required>{% for a in asignaciones %}<option value="{{ a.oficina_id }}">{{ a.oficina }}</option>{% endfor %}</select></div><div><label>Proceso asociado (opcional)</label><select name="proceso_id"><option value="">Sin proceso específico</option>{% for p in procesos %}<option value="{{ p.id }}">{{ p.codigo }} - {{ p.nombre }}</option>{% endfor %}</select></div><div><label>Título de operación / tarea</label><input type="text" name="titulo_operacion" required placeholder="Ej. Revisión de orden o reporte"></div></div><label>Detalles / observaciones</label><textarea name="descripcion_operacion" rows="2" placeholder="Describe el avance, soporte o actividad"></textarea><button type="submit">Registrar operación</button></form></section>{% endif %}
<h2 style="margin-top:28px">Tareas y operaciones de mis oficinas</h2><section class="panel">{% if operaciones %}{% for op in operaciones %}<div class="fila-op"><div><div class="etiqueta">{{ oficinas_por_id.get(op.oficina_id|string, 'Oficina') }} · Estado: {{ op.estado }}</div><strong>{{ op.titulo }}</strong>{% if op.descripcion %}<p class="muted" style="margin:4px 0 0">{{ op.descripcion }}</p>{% endif %}</div>{% if (op.estado or '') != 'completada' %}<form method="POST" style="margin:0"><input type="hidden" name="csrf_token" value="{{ csrf_token() }}"><input type="hidden" name="accion_oficina" value="completar_operacion"><input type="hidden" name="oficina_id" value="{{ op.oficina_id }}"><input type="hidden" name="operacion_id" value="{{ op.id }}"><button type="submit" style="margin-top:0">Marcar completada</button></form>{% else %}<span class="tag">Completada</span>{% endif %}</div>{% endfor %}{% else %}<p class="muted">Sin operaciones registradas o tabla <code>oficinas_operaciones</code> pendiente de migración.</p>{% endif %}</section>
<h2 style="margin-top:30px">Procesos de mis oficinas</h2>{% if procesos %}<section class="panel">{% for p in procesos %}<article class="proceso"><div class="etiqueta">{{ p.codigo }} · {{ p.tipo_proceso }} · Prioridad {{ p.nivel_prioridad }}</div><h3>{{ p.nombre }}</h3><p class="muted">{{ p.objetivo }}</p>{% if p.requiere_aprobacion %}<span class="tag">Requiere aprobación</span>{% endif %}{% if p.tiempo_objetivo_minutos %}<span class="tag">Objetivo: {{ p.tiempo_objetivo_minutos }} min</span>{% endif %}{% if p.etapas %}<details><summary>Consultar etapas ({{ p.etapas|length }})</summary>{% for e in p.etapas %}<div class="etapa"><strong>{{ e.orden }}. {{ e.nombre }}</strong><p class="muted">{{ e.descripcion }}</p>{% if e.requiere_evidencia %}<span class="tag">Requiere evidencia</span>{% endif %}{% if e.resultado_esperado %}<p class="muted">Resultado: {{ e.resultado_esperado }}</p>{% endif %}</div>{% endfor %}</details>{% endif %}</article>{% endfor %}</section>{% elif asignaciones %}<div class="panel muted">No hay procesos activos visibles para tus oficinas asignadas.</div>{% endif %}
<h2 style="margin-top:28px">Auditoría reciente de mis oficinas</h2><section class="panel">{% if auditoria_reciente %}{% for au in auditoria_reciente %}<div class="fila-op"><div><div class="etiqueta">{{ au.modulo }} · {{ au.accion }} · {{ au.creado_en }}</div><div>{{ au.descripcion }}</div></div></div>{% endfor %}{% else %}<p class="muted">Sin eventos de auditoría registrados para estas oficinas.</p>{% endif %}</section>
{% if error_oficina and asignaciones %}<div class="aviso">{{ error_oficina }}</div>{% endif %}<footer class="muted" style="text-align:center;margin-top:35px">Salomé Muebles · Acceso interno según asignación y permisos</footer></main></body></html>"""

    return render_template_string(
        plantilla_oficina,
        asignaciones=asignaciones,
        procesos=procesos,
        operaciones=operaciones,
        tareas_pendientes=tareas_pendientes,
        tareas_completadas=tareas_completadas,
        oficinas_por_id=oficinas_por_id_map,
        auditoria_reciente=auditoria_reciente,
        error_oficina=error_oficina
    )
    # =====================================================
# 14.0.1. SALOMÉ TEAMS | COLABORACIÓN, RAMAS Y PRESENCIA
# =====================================================

def _calcular_presencia_usuario(perfil, usuario_id_actual, session_ping_iso, session_estado):
    estado_cfg = "online"
    ultimo_iso = None
    if str(perfil.get("usuario_id")) == str(usuario_id_actual):
        estado_cfg = (session_estado or perfil.get("estado_presencia") or "online").lower()
        ultimo_iso = session_ping_iso or perfil.get("ultimo_latido")
    else:
        estado_cfg = (perfil.get("estado_presencia") or "online").lower()
        ultimo_iso = perfil.get("ultimo_latido")

    if estado_cfg == "offline":
        return "offline"

    if ultimo_iso:
        try:
            dt = datetime.fromisoformat(str(ultimo_iso).replace("Z", "+00:00"))
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            segundos = (datetime.now(timezone.utc) - dt).total_seconds()
            if segundos > 150:
                return "offline"
        except Exception:
            pass

    return estado_cfg if estado_cfg in ("online", "away", "offline") else "online"


def _construir_ramas_teams(cliente_admin, usuario_id, rol_actual, asignaciones_usuario):
    es_propietario = (rol_actual or "").lower() in ("propietario", "administrador")

    oficinas_db = []
    areas_db = []
    equipos_db = []
    perfiles_db = []
    asig_oficinas_db = []
    asig_areas_db = []
    cargos_db = []

    try:
        oficinas_db = (cliente_admin.table("oficinas").select("id,nombre,descripcion,activo").eq("activo", True).order("nombre").execute()).data or []
    except Exception:
        pass
    try:
        areas_db = (cliente_admin.table("areas").select("id,oficina_id,nombre,activo").eq("activo", True).order("nombre").execute()).data or []
    except Exception:
        pass
    try:
        equipos_db = (cliente_admin.table("equipos_trabajo").select("id,oficina_id,area_id,nombre,descripcion,activo").eq("activo", True).order("nombre").execute()).data or []
    except Exception:
        pass
    try:
        perfiles_db = (cliente_admin.table("perfiles").select("usuario_id,nombre_completo,correo,rol_id,activo,estado_presencia,ultimo_latido,avatar_url").eq("activo", True).order("nombre_completo").execute()).data or []
    except Exception:
        try:
            perfiles_db = (cliente_admin.table("perfiles").select("usuario_id,nombre_completo,correo,rol_id,activo").eq("activo", True).order("nombre_completo").execute()).data or []
        except Exception:
            pass
    try:
        asig_oficinas_db = (cliente_admin.table("asignaciones_oficinas").select("usuario_id,oficina_id,cargo_id,activo").eq("activo", True).execute()).data or []
    except Exception:
        pass
    try:
        asig_areas_db = (cliente_admin.table("asignaciones_areas").select("usuario_id,area_id,cargo_id,activo").eq("activo", True).execute()).data or []
    except Exception:
        pass
    try:
        cargos_db = (cliente_admin.table("cargos").select("id,nombre").eq("activo", True).execute()).data or []
    except Exception:
        pass

    cargos_map = {str(c["id"]): c.get("nombre") for c in cargos_db}
    oficinas_map = {str(o["id"]): o for o in oficinas_db}

    oficinas_permitidas = set()
    areas_permitidas = set()
    if es_propietario:
        oficinas_permitidas = {str(o["id"]) for o in oficinas_db}
        areas_permitidas = {str(a["id"]) for a in areas_db}
    else:
        for a in (asignaciones_usuario or []):
            if a.get("oficina_id"):
                oficinas_permitidas.add(str(a["oficina_id"]))
        for aa in asig_areas_db:
            if str(aa.get("usuario_id")) == str(usuario_id) and aa.get("area_id"):
                areas_permitidas.add(str(aa["area_id"]))

    canales = [
        {
            "canal_tipo": "general",
            "canal_id": "global",
            "titulo": "Anuncios Generales (Dirección)",
            "subtitulo": "Comunicados del propietario a toda la empresa" if es_propietario else "Avisos oficiales de dirección",
            "oficina_id": None,
            "area_id": None,
            "equipo_id": None,
            "solo_propietario_envia": True
        }
    ]

    for of in oficinas_db:
        oid = str(of["id"])
        if oid in oficinas_permitidas:
            canales.append({
                "canal_tipo": "oficina",
                "canal_id": oid,
                "titulo": f"Oficina · {of.get('nombre')}",
                "subtitulo": of.get("descripcion") or "Canal de oficina",
                "oficina_id": oid,
                "area_id": None,
                "equipo_id": None,
                "solo_propietario_envia": False
            })

    for ar in areas_db:
        aid = str(ar["id"])
        oid = str(ar.get("oficina_id") or "")
        if aid in areas_permitidas or (es_propietario and oid in oficinas_permitidas):
            of_nom = (oficinas_map.get(oid) or {}).get("nombre", "Oficina")
            canales.append({
                "canal_tipo": "area",
                "canal_id": aid,
                "titulo": f"Área · {ar.get('nombre')}",
                "subtitulo": f"Rama de {of_nom}",
                "oficina_id": oid or None,
                "area_id": aid,
                "equipo_id": None,
                "solo_propietario_envia": False
            })

    for eq in equipos_db:
        eid = str(eq["id"])
        oid = str(eq.get("oficina_id") or "")
        aid = str(eq.get("area_id") or "")
        if es_propietario or (oid in oficinas_permitidas and (not aid or not areas_permitidas or aid in areas_permitidas)):
            canales.append({
                "canal_tipo": "equipo",
                "canal_id": eid,
                "titulo": f"Equipo · {eq.get('nombre')}",
                "subtitulo": eq.get("descripcion") or "Equipo de trabajo",
                "oficina_id": oid or None,
                "area_id": aid or None,
                "equipo_id": eid,
                "solo_propietario_envia": False
            })

    oficinas_por_usuario = {}
    cargos_por_usuario = {}
    for ao in asig_oficinas_db:
        uid = str(ao.get("usuario_id"))
        oficinas_por_usuario.setdefault(uid, []).append(str(ao.get("oficina_id")))
        if ao.get("cargo_id") and cargos_map.get(str(ao.get("cargo_id"))):
            cargos_por_usuario[uid] = cargos_map[str(ao.get("cargo_id"))]

    ping_sesion = session.get("teams_ultimo_ping")
    estado_sesion = session.get("teams_estado_presencia")

    miembros = []
    for p in perfiles_db:
        uid = str(p.get("usuario_id"))
        ofs_u = oficinas_por_usuario.get(uid, [])
        if not es_propietario and oficinas_permitidas and not any(o in oficinas_permitidas for o in ofs_u):
            if uid != str(usuario_id):
                continue
        nombre = p.get("nombre_completo") or p.get("correo") or "Colaborador"
        iniciales = "".join(part[0].upper() for part in nombre.split()[:2]) or "SM"
        of_nombres = ", ".join((oficinas_map.get(o) or {}).get("nombre", "") for o in ofs_u if oficinas_map.get(o)) or "Dirección / General"
        miembros.append({
            "usuario_id": uid,
            "nombre": nombre,
            "correo": p.get("correo") or "",
            "iniciales": iniciales,
            "avatar_url": p.get("avatar_url") or "",
            "cargo": cargos_por_usuario.get(uid) or "Colaborador",
            "oficina_nombre": of_nombres,
            "presencia": _calcular_presencia_usuario(p, usuario_id, ping_sesion, estado_sesion)
        })

    return canales, miembros, es_propietario


@app.route("/api/teams/ping", methods=["POST"])
@login_requerido
def api_teams_ping():
    if not g.es_personal:
        return jsonify({"ok": False, "error": "Solo personal interno."}), 403
    ahora_iso = datetime.now(timezone.utc).isoformat()
    session["teams_ultimo_ping"] = ahora_iso
    estado_actual = session.get("teams_estado_presencia") or "online"
    try:
        crear_cliente_admin().table("perfiles").update({
            "ultimo_latido": ahora_iso,
            "estado_presencia": estado_actual
        }).eq("usuario_id", str(session.get("usuario_id") or "")).execute()
    except Exception:
        pass
    return jsonify({"ok": True, "estado": estado_actual, "ultimo_latido": ahora_iso})


@app.route("/api/teams/estado", methods=["POST"])
@login_requerido
def api_teams_estado():
    if not g.es_personal:
        return jsonify({"ok": False, "error": "Solo personal interno."}), 403
    if not validar_token_csrf():
        return jsonify({"ok": False, "error": "Token CSRF inválido."}), 400
    datos = request.get_json(silent=True) or {}
    nuevo_estado = str(datos.get("estado") or "online").strip().lower()
    if nuevo_estado not in ("online", "away", "offline"):
        nuevo_estado = "online"
    ahora_iso = datetime.now(timezone.utc).isoformat()
    session["teams_estado_presencia"] = nuevo_estado
    session["teams_ultimo_ping"] = ahora_iso
    try:
        crear_cliente_admin().table("perfiles").update({
            "estado_presencia": nuevo_estado,
            "ultimo_latido": ahora_iso
        }).eq("usuario_id", str(session.get("usuario_id") or "")).execute()
    except Exception:
        pass
    return jsonify({"ok": True, "estado": nuevo_estado})


@app.route("/api/teams/mensajes", methods=["GET", "POST"])
@login_requerido
def api_teams_mensajes():
    if not g.es_personal:
        return jsonify({"ok": False, "error": "Solo personal interno."}), 403

    cliente_admin = crear_cliente_admin()
    usuario_id = str(session.get("usuario_id") or "")
    canales, miembros, es_propietario = _construir_ramas_teams(
        cliente_admin,
        usuario_id,
        g.rol,
        getattr(g, "asignaciones_oficina", []) or []
    )
    claves_autorizadas = {f"{c['canal_tipo']}:{c['canal_id']}": c for c in canales}

    if request.method == "POST":
        if not validar_token_csrf():
            return jsonify({"ok": False, "error": "Token CSRF inválido."}), 400
        datos = request.get_json(silent=True) or {}
        canal_tipo = str(datos.get("canal_tipo") or "general").strip().lower()
        canal_id = str(datos.get("canal_id") or "global").strip()
        contenido = " ".join(str(datos.get("contenido") or "").strip().split())[:2000]

        if not contenido:
            return jsonify({"ok": False, "error": "El mensaje no puede estar vacío."}), 400

        clave = f"{canal_tipo}:{canal_id}"
        canal_info = claves_autorizadas.get(clave)
        if not canal_info:
            return jsonify({"ok": False, "error": "No tienes acceso a esta rama o canal."}), 403

        if canal_tipo == "general" and not es_propietario:
            return jsonify({"ok": False, "error": "Solo el propietario puede enviar anuncios generales a toda la empresa."}), 403

        nombre_remitente = (g.usuario or {}).get("nombre_completo") or (g.usuario or {}).get("correo") or "Colaborador"
        iniciales_rem = "".join(p[0].upper() for p in nombre_remitente.split()[:2]) or "SM"

        payload = {
            "canal_tipo": canal_tipo,
            "canal_id": canal_id,
            "oficina_id": canal_info.get("oficina_id") or None,
            "area_id": canal_info.get("area_id") or None,
            "equipo_id": canal_info.get("equipo_id") or None,
            "remitente_id": usuario_id,
            "remitente_nombre": nombre_remitente,
            "remitente_rol": g.rol,
            "remitente_avatar": (g.usuario or {}).get("avatar_url") or "",
            "contenido": contenido,
            "es_anuncio_global": bool(canal_tipo == "general"),
            "creado_en": datetime.now(timezone.utc).isoformat()
        }

        try:
            insertado = cliente_admin.table("mensajes_internos").insert(payload).execute()
            fila = insertado.data[0] if insertado.data else payload
            fila["iniciales"] = iniciales_rem
            registrar_auditoria(
                modulo="teams",
                accion="enviar_mensaje",
                entidad="mensajes_internos",
                entidad_id=fila.get("id"),
                oficina_id=canal_info.get("oficina_id") or None,
                area_id=canal_info.get("area_id") or None,
                descripcion=f"Mensaje en {clave}: {contenido[:120]}"
            )
            return jsonify({"ok": True, "mensaje": fila}), 201
        except Exception as error:
            print("ERROR AL GUARDAR MENSAJE TEAMS:", repr(error))
            return jsonify({
                "ok": False,
                "error": "No fue posible guardar el mensaje. Verifica la tabla mensajes_internos en Supabase."
            }), 500

    canal_tipo_q = str(request.args.get("canal_tipo") or "general").strip().lower()
    canal_id_q = str(request.args.get("canal_id") or "global").strip()
    clave_q = f"{canal_tipo_q}:{canal_id_q}"
    if clave_q not in claves_autorizadas:
        return jsonify({"ok": False, "error": "Canal no autorizado."}), 403

    mensajes = []
    try:
        r_msg = (
            cliente_admin.table("mensajes_internos")
            .select("id,canal_tipo,canal_id,remitente_id,remitente_nombre,remitente_rol,remitente_avatar,contenido,es_anuncio_global,creado_en")
            .eq("canal_tipo", canal_tipo_q)
            .eq("canal_id", canal_id_q)
            .order("creado_en", desc=False)
            .limit(100)
            .execute()
        )
        for m in (r_msg.data or []):
            nom = m.get("remitente_nombre") or "SM"
            m["iniciales"] = "".join(p[0].upper() for p in nom.split()[:2]) or "SM"
            mensajes.append(m)
    except Exception:
        mensajes = []

    return jsonify({"ok": True, "mensajes": mensajes, "miembros": miembros})


@app.route("/admin/teams")
@login_requerido
def admin_teams():
    """Centro de comunicación y colaboración tipo Teams por oficina, área, equipo y difusión global."""
    if not g.es_personal:
        flash("Este espacio interno es exclusivo del personal de Salomé Muebles.", "error")
        return redirect(url_for("perfil_cliente"))

    cliente_admin = crear_cliente_admin()
    usuario_id = str(session.get("usuario_id") or "")
    ahora_iso = datetime.now(timezone.utc).isoformat()
    session["teams_ultimo_ping"] = ahora_iso
    if not session.get("teams_estado_presencia"):
        session["teams_estado_presencia"] = "online"

    try:
        cliente_admin.table("perfiles").update({
            "ultimo_latido": ahora_iso,
            "estado_presencia": session["teams_estado_presencia"]
        }).eq("usuario_id", usuario_id).execute()
    except Exception:
        pass

    canales, miembros, es_propietario = _construir_ramas_teams(
        cliente_admin,
        usuario_id,
        g.rol,
        getattr(g, "asignaciones_oficina", []) or []
    )

    canal_inicial = canales[0] if canales else {
        "canal_tipo": "general",
        "canal_id": "global",
        "titulo": "Anuncios Generales (Dirección)"
    }

    mensajes_iniciales = []
    try:
        r_m = (
            cliente_admin.table("mensajes_internos")
            .select("id,canal_tipo,canal_id,remitente_id,remitente_nombre,remitente_rol,remitente_avatar,contenido,es_anuncio_global,creado_en")
            .eq("canal_tipo", canal_inicial["canal_tipo"])
            .eq("canal_id", canal_inicial["canal_id"])
            .order("creado_en", desc=False)
            .limit(80)
            .execute()
        )
        for m in (r_m.data or []):
            nom = m.get("remitente_nombre") or "SM"
            m["iniciales"] = "".join(p[0].upper() for p in nom.split()[:2]) or "SM"
            mensajes_iniciales.append(m)
    except Exception:
        mensajes_iniciales = []

    return render_template(
        "admin/teams.html",
        canales=canales,
        miembros=miembros,
        es_propietario=es_propietario,
        canal_inicial=canal_inicial,
        mensajes_iniciales=mensajes_iniciales
    )


# =====================================================
# 14.1. U-02 | PÁGINA DE FAVORITOS
# =====================================================

@app.route("/cliente/favoritos")
@login_requerido
@requerir_roles("cliente")
def favoritos_cliente():
    try:
        productos_favoritos = obtener_productos_favoritos()

        return render_template(
            "clientes/favoritos.html",
            productos=productos_favoritos,
            favoritos_ids={
                int(producto["id"])
                for producto in productos_favoritos
            },
            csrf_token=generar_token_csrf()
        )

    except Exception as error:
        print("=" * 60)
        print("U-02 - ERROR AL CARGAR LA PÁGINA DE FAVORITOS")
        print("TIPO:", type(error).__name__)
        print("DETALLE:", repr(error))
        print("=" * 60)

        flash(
            "No fue posible cargar tus favoritos. Inténtalo nuevamente.",
            "error"
        )

        return redirect(url_for("perfil_cliente"))


# =====================================================
# 14.2. U-02 | AGREGAR FAVORITO
# =====================================================

@app.route(
    "/cliente/favoritos/agregar/<int:producto_id>",
    methods=["POST"]
)
@login_requerido
@requerir_roles("cliente")
def agregar_favorito(producto_id):
    if not validar_token_csrf():
        flash(
            "La solicitud no pudo validarse. Actualiza la página e inténtalo nuevamente.",
            "error"
        )
        return obtener_destino_favoritos(
            request.form.get("origen"),
            request.form.get("producto_id")
        )

    usuario_id = str(session.get("usuario_id") or "")

    if not usuario_id:
        flash("No se pudo identificar tu sesión.", "error")
        return redirect(url_for("login"))

    try:
        cliente = crear_cliente_usuario()

        if not validar_producto_favorito(cliente, producto_id):
            flash(
                "Este producto no está disponible para guardarlo.",
                "error"
            )
            return obtener_destino_favoritos(
                request.form.get("origen"),
                request.form.get("producto_id")
            )

        existente = (
            cliente.table("favoritos")
            .select("id")
            .eq("usuario_id", usuario_id)
            .eq("producto_id", producto_id)
            .limit(1)
            .execute()
        )

        if existente.data:
            flash(
                "Este producto ya está en tus favoritos.",
                "info"
            )
            return obtener_destino_favoritos(
                request.form.get("origen"),
                request.form.get("producto_id")
            )

        cliente.table("favoritos").insert({
            "usuario_id": usuario_id,
            "producto_id": producto_id
        }).execute()

        flash(
            "Producto agregado a tus favoritos.",
            "success"
        )

        print(
            "U-02 - FAVORITO AGREGADO:",
            "USUARIO:", usuario_id,
            "PRODUCTO:", producto_id
        )

    except Exception as error:
        print("=" * 60)
        print("U-02 - ERROR AL AGREGAR FAVORITO")
        print("TIPO:", type(error).__name__)
        print("DETALLE:", repr(error))
        print("=" * 60)

        flash(
            "No fue posible guardar este favorito. Inténtalo nuevamente.",
            "error"
        )

    return obtener_destino_favoritos(
        request.form.get("origen"),
        request.form.get("producto_id")
    )


# =====================================================
# 14.3. U-02 | ELIMINAR FAVORITO
# =====================================================

@app.route(
    "/cliente/favoritos/eliminar/<int:producto_id>",
    methods=["POST"]
)
@login_requerido
@requerir_roles("cliente")
def eliminar_favorito(producto_id):
    if not validar_token_csrf():
        flash(
            "La solicitud no pudo validarse. Actualiza la página e inténtalo nuevamente.",
            "error"
        )
        return obtener_destino_favoritos(
            request.form.get("origen"),
            request.form.get("producto_id")
        )

    usuario_id = str(session.get("usuario_id") or "")

    if not usuario_id:
        flash("No se pudo identificar tu sesión.", "error")
        return redirect(url_for("login"))

    try:
        cliente = crear_cliente_usuario()

        (
            cliente.table("favoritos")
            .delete()
            .eq("usuario_id", usuario_id)
            .eq("producto_id", producto_id)
            .execute()
        )

        flash(
            "Producto eliminado de tus favoritos.",
            "success"
        )

        print(
            "U-02 - FAVORITO ELIMINADO:",
            "USUARIO:", usuario_id,
            "PRODUCTO:", producto_id
        )

    except Exception as error:
        print("=" * 60)
        print("U-02 - ERROR AL ELIMINAR FAVORITO")
        print("TIPO:", type(error).__name__)
        print("DETALLE:", repr(error))
        print("=" * 60)

        flash(
            "No fue posible eliminar este favorito. Inténtalo nuevamente.",
            "error"
        )

    return obtener_destino_favoritos(
        request.form.get("origen"),
        request.form.get("producto_id")
    )


# =====================================================
# 15. MÓDULO ADMINISTRATIVO
# =====================================================

@app.route("/admin")
@login_requerido
@requerir_roles("propietario", "administrador")
def admin_dashboard():
    cliente_admin = crear_cliente_admin()
    metricas = {
        "empleados_activos": 0,
        "oficinas_activas": 0,
        "areas_activas": 0,
        "productos_activos": 0,
        "bajo_stock": 0,
        "pedidos_total": 0,
        "ventas_cop": Decimal("0.00"),
        "procesos_activos": 0
    }
    actividad_reciente = []

    try:
        perfiles_db = (
            cliente_admin.table("perfiles")
            .select("usuario_id,nombre_completo,correo,activo")
            .eq("activo", True)
            .execute()
        ).data or []
        metricas["empleados_activos"] = len(perfiles_db)
    except Exception:
        pass

    try:
        oficinas_db = (
            cliente_admin.table("oficinas")
            .select("id,nombre,activo")
            .eq("activo", True)
            .execute()
        ).data or []
        metricas["oficinas_activas"] = len(oficinas_db)
    except Exception:
        pass

    try:
        areas_db = (
            cliente_admin.table("areas")
            .select("id,nombre,activo")
            .eq("activo", True)
            .execute()
        ).data or []
        metricas["areas_activas"] = len(areas_db)
    except Exception:
        pass

    try:
        productos_db = (
            cliente_admin.table("productos")
            .select("id,nombre,stock,activo")
            .eq("activo", True)
            .execute()
        ).data or []
        metricas["productos_activos"] = len(productos_db)
        metricas["bajo_stock"] = sum(
            1 for p in productos_db if int(p.get("stock") or 0) <= 5
        )
    except Exception:
        pass

    try:
        pedidos_db = (
            cliente_admin.table("pedidos")
            .select("id,numero_pedido,total,estado,creado_en")
            .order("creado_en", desc=True)
            .limit(200)
            .execute()
        ).data or []
        metricas["pedidos_total"] = len(pedidos_db)
        total_ventas = Decimal("0.00")
        for ped in pedidos_db:
            if (ped.get("estado") or "").lower() not in ("cancelado", "anulado"):
                try:
                    total_ventas += Decimal(str(ped.get("total") or "0"))
                except (InvalidOperation, TypeError, ValueError):
                    pass
        metricas["ventas_cop"] = total_ventas.quantize(Decimal("0.01"))
    except Exception:
        pass

    try:
        procesos_db = (
            cliente_admin.table("procesos_oficina")
            .select("id,activo")
            .eq("activo", True)
            .execute()
        ).data or []
        metricas["procesos_activos"] = len(procesos_db)
    except Exception:
        pass

    try:
        aud_db = (
            cliente_admin.table("auditoria_sistema")
            .select("id,modulo,accion,descripcion,creado_en")
            .order("creado_en", desc=True)
            .limit(15)
            .execute()
        ).data or []
        actividad_reciente = aud_db
    except Exception:
        actividad_reciente = []

    return render_template(
        "admin/dashboard.html",
        metricas=metricas,
        actividad_reciente=actividad_reciente,
        permisos_usuario=sorted(list(g.permisos or set())),
        asignaciones_oficina=getattr(g, "asignaciones_oficina", []) or []
    )


def _parsear_lista_o_medios(texto_raw, es_medio=False):
    """Convierte líneas o comas en lista limpia para galería, acabados o materiales."""
    if not texto_raw:
        return []
    elementos = [
        " ".join(parte.strip().split())
        for parte in re.split(r"[\r\n,]+", str(texto_raw))
        if " ".join(parte.strip().split())
    ]
    if not es_medio:
        return elementos
    return [{"url": url, "tipo": "media"} for url in elementos]


def _subir_archivo_multimedia_supabase(cliente_admin, archivo, carpeta="productos"):
    """Sube un archivo de foto, video o animación a Supabase Storage si está disponible."""
    if not archivo or not getattr(archivo, "filename", ""):
        return None
    nombre_seguro = re.sub(r"[^a-zA-Z0-9._-]+", "-", archivo.filename).strip("-") or "archivo"
    ruta = f"{carpeta}/{datetime.now().strftime('%Y%m%d')}/{secrets.token_hex(4)}-{nombre_seguro}"
    contenido = archivo.read()
    if not contenido:
        return None
    content_type = archivo.mimetype or "application/octet-stream"
    cliente_admin.storage.from_(SUPABASE_STORAGE_BUCKET).upload(
        ruta,
        contenido,
        file_options={"content-type": content_type, "upsert": "true"}
    )
    url_publica = cliente_admin.storage.from_(SUPABASE_STORAGE_BUCKET).get_public_url(ruta)
    if isinstance(url_publica, dict):
        return url_publica.get("publicUrl") or url_publica.get("public_url")
    return str(url_publica) if url_publica else None


@app.route("/admin/inventario", methods=["GET", "POST"])
@login_requerido
@requerir_permiso("inventario.gestionar")
def admin_inventario():
    cliente_admin = crear_cliente_admin()
    actor_id = str(session.get("usuario_id") or "")

    if request.method == "POST":
        if not validar_token_csrf():
            flash("La solicitud no superó la validación de seguridad.", "error")
            return redirect(url_for("admin_inventario"))

        accion = (request.form.get("accion_inventario") or "").strip()

        try:
            if accion == "registrar_producto":
                nombre = " ".join((request.form.get("nombre") or "").strip().split())
                referencia = " ".join((request.form.get("referencia") or "").strip().split())
                categoria_id = (request.form.get("categoria_id") or "").strip() or None
                descripcion_corta = " ".join((request.form.get("descripcion_corta") or "").strip().split())
                precio_raw = (request.form.get("precio") or "0").strip().replace(",", ".")
                stock_raw = (request.form.get("stock") or "0").strip()
                publicado = bool(request.form.get("publicado"))

                imagen_url = (request.form.get("imagen_url") or "").strip() or None
                video_url = (request.form.get("video_url") or "").strip() or None
                animacion_url = (request.form.get("animacion_url") or "").strip() or None

                try:
                    archivo_img = request.files.get("imagen_archivo")
                    if archivo_img and archivo_img.filename:
                        imagen_url = _subir_archivo_multimedia_supabase(cliente_admin, archivo_img, "imagenes") or imagen_url
                except Exception as err_img:
                    print("AVISO SUBIDA IMAGEN:", repr(err_img))

                try:
                    archivo_vid = request.files.get("video_archivo")
                    if archivo_vid and archivo_vid.filename:
                        video_url = _subir_archivo_multimedia_supabase(cliente_admin, archivo_vid, "videos") or video_url
                except Exception as err_vid:
                    print("AVISO SUBIDA VIDEO:", repr(err_vid))

                try:
                    archivo_anim = request.files.get("animacion_archivo")
                    if archivo_anim and archivo_anim.filename:
                        animacion_url = _subir_archivo_multimedia_supabase(cliente_admin, archivo_anim, "animaciones") or animacion_url
                except Exception as err_anim:
                    print("AVISO SUBIDA ANIMACIÓN:", repr(err_anim))

                galeria_items = _parsear_lista_o_medios(request.form.get("galeria_urls"), es_medio=True)
                if not galeria_items and imagen_url:
                    galeria_items = [{"url": imagen_url, "tipo": "imagen"}]

                acabados_lista = _parsear_lista_o_medios(request.form.get("acabados_texto"))
                materiales_lista = _parsear_lista_o_medios(request.form.get("materiales_texto"))
                medidas_obj = {
                    "alto": (request.form.get("alto") or "").strip() or None,
                    "ancho": (request.form.get("ancho") or "").strip() or None,
                    "profundidad": (request.form.get("profundidad") or "").strip() or None,
                }
                peso_val = (request.form.get("peso") or "").strip() or None
                caracteristicas_obj = {
                    "estructura": (request.form.get("estructura") or "").strip() or None,
                    "garantia": (request.form.get("garantia") or "").strip() or None,
                    "cuidados": (request.form.get("cuidados") or "").strip() or None,
                }

                if len(nombre) < 2:
                    raise ValueError("El nombre del producto debe tener al menos 2 caracteres.")

                try:
                    precio_val = Decimal(precio_raw)
                    stock_val = int(stock_raw)
                except (InvalidOperation, ValueError, TypeError):
                    raise ValueError("Precio o stock no válidos.")

                if not precio_val.is_finite() or precio_val < 0 or stock_val < 0:
                    raise ValueError("El precio y el stock no pueden ser negativos.")

                slug_base = re.sub(r"[^a-z0-9]+", "-", nombre.lower()).strip("-") or "producto"
                slug = f"{slug_base}-{secrets.token_hex(2)}"

                insertado = (
                    cliente_admin.table("productos")
                    .insert({
                        "nombre": nombre,
                        "slug": slug,
                        "referencia": referencia or None,
                        "categoria_id": categoria_id,
                        "descripcion_corta": descripcion_corta or None,
                        "precio": str(precio_val.quantize(Decimal("0.01"))),
                        "stock": stock_val,
                        "activo": True,
                        "publicado": publicado,
                        "imagen_url": imagen_url,
                        "video_url": video_url,
                        "animacion_url": animacion_url,
                        "galeria": galeria_items,
                        "acabados": acabados_lista,
                        "materiales": materiales_lista,
                        "medidas": medidas_obj,
                        "peso": peso_val,
                        "caracteristicas": caracteristicas_obj,
                    })
                    .execute()
                )
                nuevo_prod = insertado.data[0] if insertado.data else {}
                prod_id = nuevo_prod.get("id")

                try:
                    cliente_admin.table("inventario_movimientos").insert({
                        "producto_id": prod_id,
                        "tipo_movimiento": "entrada",
                        "cantidad": stock_val,
                        "stock_anterior": 0,
                        "stock_nuevo": stock_val,
                        "motivo": "Registro inicial de producto",
                        "usuario_id": actor_id or None,
                        "creado_en": datetime.now().isoformat()
                    }).execute()
                except Exception:
                    pass

                registrar_auditoria(
                    modulo="inventario",
                    accion="registrar_producto",
                    entidad="productos",
                    entidad_id=prod_id,
                    descripcion=f"Producto '{nombre}' creado con stock {stock_val}.",
                    detalles={"precio": str(precio_val), "stock": stock_val}
                )
                flash("Producto registrado en el inventario real.", "success")

            elif accion == "editar_producto":
                producto_id_raw = (request.form.get("producto_id") or "").strip()
                nombre = " ".join((request.form.get("nombre") or "").strip().split())
                referencia = " ".join((request.form.get("referencia") or "").strip().split())
                categoria_id = (request.form.get("categoria_id") or "").strip() or None
                descripcion_corta = " ".join((request.form.get("descripcion_corta") or "").strip().split())
                precio_raw = (request.form.get("precio") or "0").strip().replace(",", ".")
                stock_raw = (request.form.get("stock") or "0").strip()
                publicado = bool(request.form.get("publicado"))

                imagen_url = (request.form.get("imagen_url") or "").strip() or None
                video_url = (request.form.get("video_url") or "").strip() or None
                animacion_url = (request.form.get("animacion_url") or "").strip() or None

                try:
                    archivo_img = request.files.get("imagen_archivo")
                    if archivo_img and archivo_img.filename:
                        imagen_url = _subir_archivo_multimedia_supabase(cliente_admin, archivo_img, "imagenes") or imagen_url
                except Exception as err_img:
                    print("AVISO SUBIDA IMAGEN EDICIÓN:", repr(err_img))

                try:
                    archivo_vid = request.files.get("video_archivo")
                    if archivo_vid and archivo_vid.filename:
                        video_url = _subir_archivo_multimedia_supabase(cliente_admin, archivo_vid, "videos") or video_url
                except Exception as err_vid:
                    print("AVISO SUBIDA VIDEO EDICIÓN:", repr(err_vid))

                try:
                    archivo_anim = request.files.get("animacion_archivo")
                    if archivo_anim and archivo_anim.filename:
                        animacion_url = _subir_archivo_multimedia_supabase(cliente_admin, archivo_anim, "animaciones") or animacion_url
                except Exception as err_anim:
                    print("AVISO SUBIDA ANIMACIÓN EDICIÓN:", repr(err_anim))

                galeria_items = _parsear_lista_o_medios(request.form.get("galeria_urls"), es_medio=True)
                if not galeria_items and imagen_url:
                    galeria_items = [{"url": imagen_url, "tipo": "imagen"}]

                acabados_lista = _parsear_lista_o_medios(request.form.get("acabados_texto"))
                materiales_lista = _parsear_lista_o_medios(request.form.get("materiales_texto"))
                medidas_obj = {
                    "alto": (request.form.get("alto") or "").strip() or None,
                    "ancho": (request.form.get("ancho") or "").strip() or None,
                    "profundidad": (request.form.get("profundidad") or "").strip() or None,
                }
                peso_val = (request.form.get("peso") or "").strip() or None
                caracteristicas_obj = {
                    "estructura": (request.form.get("estructura") or "").strip() or None,
                    "garantia": (request.form.get("garantia") or "").strip() or None,
                    "cuidados": (request.form.get("cuidados") or "").strip() or None,
                }

                try:
                    producto_id = int(producto_id_raw)
                    precio_val = Decimal(precio_raw)
                    stock_val = int(stock_raw)
                except (TypeError, ValueError, InvalidOperation):
                    raise ValueError("ID, precio o stock no válidos al editar el producto.")

                if len(nombre) < 2:
                    raise ValueError("El nombre del producto debe tener al menos 2 caracteres.")
                if not precio_val.is_finite() or precio_val < 0 or stock_val < 0:
                    raise ValueError("El precio y el stock no pueden ser negativos.")

                cliente_admin.table("productos").update({
                    "nombre": nombre,
                    "referencia": referencia or None,
                    "categoria_id": categoria_id,
                    "descripcion_corta": descripcion_corta or None,
                    "precio": str(precio_val.quantize(Decimal("0.01"))),
                    "stock": stock_val,
                    "publicado": publicado,
                    "imagen_url": imagen_url,
                    "video_url": video_url,
                    "animacion_url": animacion_url,
                    "galeria": galeria_items,
                    "acabados": acabados_lista,
                    "materiales": materiales_lista,
                    "medidas": medidas_obj,
                    "peso": peso_val,
                    "caracteristicas": caracteristicas_obj,
                }).eq("id", producto_id).execute()

                registrar_auditoria(
                    modulo="catalogo",
                    accion="editar_producto",
                    entidad="productos",
                    entidad_id=producto_id,
                    descripcion=f"Producto '{nombre}' actualizado (ficha técnica y multimedia).",
                    detalles={"video_url": video_url, "animacion_url": animacion_url}
                )
                flash(f"Producto '{nombre}' actualizado con su ficha técnica y multimedia.", "success")

            elif accion == "registrar_movimiento":
                producto_id_raw = (request.form.get("producto_id") or "").strip()
                tipo_mov = (request.form.get("tipo_movimiento") or "").strip().lower()
                cantidad_raw = (request.form.get("cantidad") or "0").strip()
                motivo = " ".join((request.form.get("motivo") or "").strip().split())

                try:
                    producto_id = int(producto_id_raw)
                    cantidad_ingresada = int(cantidad_raw)
                except (TypeError, ValueError):
                    raise ValueError("Producto o cantidad no válidos.")

                if cantidad_ingresada <= 0:
                    raise ValueError("La cantidad debe ser mayor que cero.")

                if tipo_mov not in ("entrada", "salida", "ajuste"):
                    raise ValueError("Tipo de movimiento inválido.")

                prod_resp = (
                    cliente_admin.table("productos")
                    .select("id,nombre,stock")
                    .eq("id", producto_id)
                    .limit(1)
                    .execute()
                )
                prod_rows = prod_resp.data or []
                if not prod_rows:
                    raise ValueError("El producto seleccionado no existe.")

                stock_anterior = int(prod_rows[0].get("stock") or 0)
                if tipo_mov == "entrada":
                    stock_nuevo = stock_anterior + cantidad_ingresada
                elif tipo_mov == "salida":
                    if cantidad_ingresada > stock_anterior:
                        raise ValueError(
                            f"Stock insuficiente para salida. Disponible: {stock_anterior}."
                        )
                    stock_nuevo = stock_anterior - cantidad_ingresada
                else:
                    stock_nuevo = cantidad_ingresada

                cliente_admin.table("productos").update({
                    "stock": stock_nuevo
                }).eq("id", producto_id).execute()

                try:
                    cliente_admin.table("inventario_movimientos").insert({
                        "producto_id": producto_id,
                        "tipo_movimiento": tipo_mov,
                        "cantidad": cantidad_ingresada,
                        "stock_anterior": stock_anterior,
                        "stock_nuevo": stock_nuevo,
                        "motivo": motivo or f"Movimiento {tipo_mov}",
                        "usuario_id": actor_id or None,
                        "creado_en": datetime.now().isoformat()
                    }).execute()
                except Exception:
                    pass

                registrar_auditoria(
                    modulo="inventario",
                    accion=f"movimiento_{tipo_mov}",
                    entidad="productos",
                    entidad_id=producto_id,
                    descripcion=(
                        f"{tipo_mov.capitalize()} en '{prod_rows[0].get('nombre')}': "
                        f"stock {stock_anterior} -> {stock_nuevo}."
                    ),
                    detalles={
                        "tipo_movimiento": tipo_mov,
                        "cantidad": cantidad_ingresada,
                        "stock_anterior": stock_anterior,
                        "stock_nuevo": stock_nuevo,
                        "motivo": motivo
                    }
                )
                flash(
                    f"Movimiento ({tipo_mov}) aplicado. Stock actual: {stock_nuevo}.",
                    "success"
                )

            else:
                raise ValueError("Acción de inventario no reconocida.")

        except Exception as error:
            print("ERROR INVENTARIO:", type(error).__name__, repr(error))
            flash(str(error), "error")

        return redirect(url_for("admin_inventario"))

    productos = []
    categorias = []
    movimientos = []
    try:
        productos = (
            cliente_admin.table("productos")
            .select(
                "id,nombre,referencia,categoria_id,descripcion_corta,precio,stock,"
                "activo,publicado,imagen_url,video_url,animacion_url,galeria,"
                "acabados,materiales,medidas,peso,caracteristicas"
            )
            .order("nombre")
            .execute()
        ).data or []
    except Exception as error:
        print("ERROR CONSULTA PRODUCTOS INVENTARIO:", repr(error))

    try:
        categorias = (
            cliente_admin.table("categorias_productos")
            .select("id,nombre,activo")
            .eq("activo", True)
            .order("nombre")
            .execute()
        ).data or []
    except Exception:
        categorias = []

    try:
        movimientos = (
            cliente_admin.table("inventario_movimientos")
            .select("id,producto_id,tipo_movimiento,cantidad,stock_anterior,stock_nuevo,motivo,usuario_id,creado_en")
            .order("creado_en", desc=True)
            .limit(100)
            .execute()
        ).data or []
    except Exception:
        movimientos = []

    bajo_inventario = [
        p for p in productos
        if p.get("activo") and int(p.get("stock") or 0) <= 5
    ]

    return render_template(
        "admin/inventario.html",
        productos=productos,
        categorias=categorias,
        movimientos=movimientos,
        bajo_inventario=bajo_inventario,
        csrf_token=generar_token_csrf()
    )


@app.route("/admin/contabilidad")
@login_requerido
@requerir_permiso("contabilidad.gestionar")
def admin_contabilidad():
    cliente_admin = crear_cliente_admin()
    pedidos = []
    pagos = []
    try:
        pedidos = (
            cliente_admin.table("pedidos")
            .select("id,numero_pedido,nombre_cliente,subtotal,descuento,costo_envio,total,estado,creado_en")
            .order("creado_en", desc=True)
            .limit(100)
            .execute()
        ).data or []
    except Exception:
        pedidos = []

    try:
        pagos = (
            cliente_admin.table("pagos")
            .select("id,pedido_id,metodo_pago,estado,valor,creado_en")
            .order("creado_en", desc=True)
            .limit(100)
            .execute()
        ).data or []
    except Exception:
        pagos = []

    return render_template(
        "admin/contabilidad.html",
        pedidos=pedidos,
        pagos=pagos
    )


@app.route("/admin/nomina", methods=["GET", "POST"])
@login_requerido
@requerir_permiso("nomina.gestionar")
def admin_nomina():
    cliente_admin = crear_cliente_admin()
    actor_id = str(session.get("usuario_id") or "")

    if request.method == "POST":
        if not validar_token_csrf():
            flash("La solicitud no superó la validación de seguridad.", "error")
            return redirect(url_for("admin_nomina"))

        accion_nomina = (request.form.get("accion_nomina") or "").strip()

        try:
            if accion_nomina == "crear_periodo":
                nombre_periodo = " ".join((request.form.get("nombre_periodo") or "").strip().split())
                fecha_inicio = (request.form.get("fecha_inicio") or "").strip()
                fecha_fin = (request.form.get("fecha_fin") or "").strip()
                if not nombre_periodo or not fecha_inicio or not fecha_fin:
                    raise ValueError("Completa nombre, fecha inicio y fecha fin del periodo.")

                r_per = (
                    cliente_admin.table("nomina_periodos")
                    .insert({
                        "nombre": nombre_periodo,
                        "fecha_inicio": fecha_inicio,
                        "fecha_fin": fecha_fin,
                        "estado": "abierto",
                        "creado_por": actor_id or None,
                        "creado_en": datetime.now().isoformat()
                    })
                    .execute()
                )
                per_id = r_per.data[0]["id"] if r_per.data else None
                registrar_auditoria(
                    modulo="nomina",
                    accion="crear_periodo",
                    entidad="nomina_periodos",
                    entidad_id=per_id,
                    descripcion=f"Periodo de nómina creado: {nombre_periodo} ({fecha_inicio} a {fecha_fin})."
                )
                flash("Periodo de nómina creado.", "success")

            elif accion_nomina == "registrar_novedad":
                periodo_id = (request.form.get("periodo_id") or "").strip()
                empleado_id = (request.form.get("empleado_id") or "").strip()
                tipo_concepto = (request.form.get("tipo_concepto") or "").strip().lower()
                concepto = " ".join((request.form.get("concepto") or "").strip().split())
                valor_raw = (request.form.get("valor") or "0").strip().replace(",", ".")

                if not periodo_id or not empleado_id or not concepto:
                    raise ValueError("Selecciona periodo, empleado y concepto.")
                if tipo_concepto not in ("devengado", "deduccion"):
                    raise ValueError("El tipo debe ser devengado o deduccion.")

                try:
                    valor_dec = Decimal(valor_raw).quantize(Decimal("0.01"))
                except (InvalidOperation, ValueError, TypeError):
                    raise ValueError("Valor monetario no válido.")

                if valor_dec <= 0:
                    raise ValueError("El valor de la novedad debe ser mayor que cero.")

                r_nov = (
                    cliente_admin.table("nomina_novedades")
                    .insert({
                        "periodo_id": periodo_id,
                        "usuario_id": empleado_id,
                        "tipo": tipo_concepto,
                        "concepto": concepto[:180],
                        "valor": str(valor_dec),
                        "registrado_por": actor_id or None,
                        "creado_en": datetime.now().isoformat()
                    })
                    .execute()
                )
                nov_id = r_nov.data[0]["id"] if r_nov.data else None
                registrar_auditoria(
                    modulo="nomina",
                    accion="registrar_novedad",
                    entidad="nomina_novedades",
                    entidad_id=nov_id,
                    descripcion=f"Novedad {tipo_concepto} ({concepto}) por {valor_dec} COP.",
                    detalles={"periodo_id": periodo_id, "usuario_id": empleado_id, "valor": str(valor_dec)}
                )
                flash("Novedad de nómina registrada.", "success")

            elif accion_nomina == "liquidar_periodo":
                periodo_id = (request.form.get("periodo_id") or "").strip()
                salario_base_raw = (request.form.get("salario_base") or "0").strip().replace(",", ".")
                if not periodo_id:
                    raise ValueError("Selecciona el periodo a liquidar.")

                try:
                    salario_base = Decimal(salario_base_raw).quantize(Decimal("0.01"))
                except (InvalidOperation, ValueError, TypeError):
                    raise ValueError("Salario base no válido.")

                if salario_base < 0:
                    raise ValueError("El salario base no puede ser negativo.")

                empleados_liq = (
                    cliente_admin.table("perfiles")
                    .select("usuario_id,nombre_completo")
                    .eq("activo", True)
                    .execute()
                ).data or []

                novedades_per = (
                    cliente_admin.table("nomina_novedades")
                    .select("usuario_id,tipo,valor")
                    .eq("periodo_id", periodo_id)
                    .execute()
                ).data or []

                comprobantes_insert = []
                for emp in empleados_liq:
                    uid = str(emp["usuario_id"])
                    dev_extra = Decimal("0.00")
                    ded_total = Decimal("0.00")
                    for nov in novedades_per:
                        if str(nov.get("usuario_id")) != uid:
                            continue
                        try:
                            v = Decimal(str(nov.get("valor") or "0"))
                        except (InvalidOperation, TypeError, ValueError):
                            v = Decimal("0.00")
                        if (nov.get("tipo") or "").lower() == "devengado":
                            dev_extra += v
                        elif (nov.get("tipo") or "").lower() == "deduccion":
                            ded_total += v

                    total_devengado = (salario_base + dev_extra).quantize(Decimal("0.01"))
                    neto_pagar = (total_devengado - ded_total).quantize(Decimal("0.01"))
                    comprobantes_insert.append({
                        "periodo_id": periodo_id,
                        "usuario_id": uid,
                        "salario_base": str(salario_base),
                        "total_devengado": str(total_devengado),
                        "total_deducciones": str(ded_total),
                        "neto_pagar": str(neto_pagar),
                        "estado": "liquidado",
                        "liquidado_por": actor_id or None,
                        "creado_en": datetime.now().isoformat()
                    })

                if comprobantes_insert:
                    cliente_admin.table("nomina_liquidaciones").insert(comprobantes_insert).execute()

                cliente_admin.table("nomina_periodos").update({
                    "estado": "liquidado",
                    "actualizado_en": datetime.now().isoformat()
                }).eq("id", periodo_id).execute()

                registrar_auditoria(
                    modulo="nomina",
                    accion="liquidar_periodo",
                    entidad="nomina_periodos",
                    entidad_id=periodo_id,
                    descripcion=f"Periodo {periodo_id} liquidado ({len(comprobantes_insert)} comprobantes)."
                )
                flash(
                    f"Periodo liquidado. Comprobantes generados: {len(comprobantes_insert)}.",
                    "success"
                )

            else:
                raise ValueError("Acción de nómina no reconocida.")

        except Exception as error:
            print("ERROR NÓMINA:", type(error).__name__, repr(error))
            flash(
                f"No fue posible completar la operación de nómina ({error}). Verifica las tablas nomina_* en Supabase.",
                "error"
            )

        return redirect(url_for("admin_nomina"))

    empleados = []
    asignaciones_oficina = []
    cargos = []
    periodos = []
    novedades = []
    liquidaciones = []

    try:
        empleados = (
            cliente_admin.table("perfiles")
            .select("usuario_id,nombre_completo,correo,rol_id,activo")
            .eq("activo", True)
            .order("nombre_completo")
            .execute()
        ).data or []
    except Exception:
        empleados = []

    try:
        asignaciones_oficina = (
            cliente_admin.table("asignaciones_oficinas")
            .select("usuario_id,oficina_id,cargo_id,es_principal,activo")
            .eq("activo", True)
            .execute()
        ).data or []
    except Exception:
        asignaciones_oficina = []

    try:
        cargos = (
            cliente_admin.table("cargos")
            .select("id,nombre,activo")
            .eq("activo", True)
            .execute()
        ).data or []
    except Exception:
        cargos = []

    try:
        periodos = (
            cliente_admin.table("nomina_periodos")
            .select("id,nombre,fecha_inicio,fecha_fin,estado,creado_en")
            .order("creado_en", desc=True)
            .execute()
        ).data or []
    except Exception:
        periodos = []

    try:
        novedades = (
            cliente_admin.table("nomina_novedades")
            .select("id,periodo_id,usuario_id,tipo,concepto,valor,creado_en")
            .order("creado_en", desc=True)
            .limit(100)
            .execute()
        ).data or []
    except Exception:
        novedades = []

    try:
        liquidaciones = (
            cliente_admin.table("nomina_liquidaciones")
            .select("id,periodo_id,usuario_id,salario_base,total_devengado,total_deducciones,neto_pagar,estado,creado_en")
            .order("creado_en", desc=True)
            .limit(150)
            .execute()
        ).data or []
    except Exception:
        liquidaciones = []

    return render_template(
        "admin/nomina.html",
        empleados=empleados,
        asignaciones_oficina=asignaciones_oficina,
        cargos=cargos,
        periodos=periodos,
        novedades=novedades,
        liquidaciones=liquidaciones,
        csrf_token=generar_token_csrf()
    )


@app.route("/admin/promociones")
@login_requerido
@requerir_permiso("promociones.gestionar")
def admin_promociones():
    return render_template(
        "admin/gestionar_promo.html",
        promo_actual=obtener_promocion_del_dia()
    )


# =====================================================
# 15.1. CENTRO DE CONTROL DEL PROPIETARIO - PERSONAL Y OFICINAS
# =====================================================

@app.route("/admin/centro-personal", methods=["GET", "POST"])
@login_requerido
def admin_centro_personal():

    if g.rol != "propietario":
        flash("Acceso exclusivo del propietario.", "error")
        return redirect(url_for("index"))

    cliente = crear_cliente_admin()
    propietario_id = str(
        session.get("usuario_id")
        or (g.usuario or {}).get("usuario_id")
        or ""
    )

    if request.method == "POST":

        if not validar_token_csrf():
            flash("Token de seguridad inválido.", "error")
            return redirect(url_for("admin_centro_personal"))

        accion = request.form.get("accion", "").strip()

        try:

            if accion == "asignar":

                usuario_id = request.form.get("usuario_id", "").strip()
                rol_id = request.form.get("rol_id", "").strip()
                oficina_id = request.form.get("oficina_id", "").strip()
                cargo_id = request.form.get("cargo_id", "").strip()
                area_id = request.form.get("area_id", "").strip()
                estado_vinculacion = (request.form.get("estado_vinculacion") or "activo").strip().lower()
                permiso_id = (request.form.get("permiso_id") or "").strip()

                if not all([usuario_id, rol_id, oficina_id]):
                    raise ValueError(
                        "Selecciona empleado, rol y oficina."
                    )

                empleado = (
                    cliente.table("perfiles")
                    .select("usuario_id")
                    .eq("usuario_id", usuario_id)
                    .limit(1)
                    .execute()
                )

                if not empleado.data:
                    raise ValueError("El empleado seleccionado no existe.")

                rol = (
                    cliente.table("roles")
                    .select("id,nombre")
                    .eq("id", rol_id)
                    .limit(1)
                    .execute()
                )

                if not rol.data:
                    raise ValueError("El rol seleccionado no existe.")

                if rol.data[0]["nombre"].lower() == "cliente":
                    raise ValueError(
                        "No se puede asignar el rol cliente a un empleado."
                    )

                oficina = (
                    cliente.table("oficinas")
                    .select("id,nombre")
                    .eq("id", oficina_id)
                    .eq("activo", True)
                    .limit(1)
                    .execute()
                )

                if not oficina.data:
                    raise ValueError("La oficina no existe o está inactiva.")

                if cargo_id:
                    cargo = (
                        cliente.table("cargos")
                        .select("id,nombre")
                        .eq("id", cargo_id)
                        .eq("activo", True)
                        .limit(1)
                        .execute()
                    )

                    if not cargo.data:
                        raise ValueError("El cargo no existe o está inactivo.")

                    relacion = (
                        cliente.table("oficinas_cargos")
                        .select("id")
                        .eq("oficina_id", oficina_id)
                        .eq("cargo_id", cargo_id)
                        .eq("activo", True)
                        .limit(1)
                        .execute()
                    )

                    if not relacion.data:
                        raise ValueError(
                            "Ese cargo no está habilitado para la oficina elegida."
                        )

                vinculacion_activa = estado_vinculacion != "inactivo"

                cliente.table("perfiles").update({
                    "rol_id": rol_id,
                    "activo": vinculacion_activa,
                    "updated_at": datetime.now().isoformat()
                }).eq("usuario_id", usuario_id).execute()

                asignacion_existente = (
                    cliente.table("asignaciones_oficinas")
                    .select("id")
                    .eq("usuario_id", usuario_id)
                    .eq("oficina_id", oficina_id)
                    .eq("activo", True)
                    .limit(1)
                    .execute()
                )

                if asignacion_existente.data:
                    asignacion_id = asignacion_existente.data[0]["id"]

                    cliente.table("asignaciones_oficinas").update({
                        "cargo_id": cargo_id or None,
                        "es_principal": True,
                        "activo": vinculacion_activa,
                        "asignado_por": propietario_id or None,
                        "updated_at": datetime.now().isoformat()
                    }).eq("id", asignacion_id).execute()

                else:
                    nueva_asignacion = (
                        cliente.table("asignaciones_oficinas")
                        .insert({
                            "usuario_id": usuario_id,
                            "oficina_id": oficina_id,
                            "cargo_id": cargo_id or None,
                            "asignado_por": propietario_id or None,
                            "es_principal": True,
                            "activo": vinculacion_activa
                        })
                        .execute()
                    )

                    asignacion_id = (
                        nueva_asignacion.data[0]["id"]
                        if nueva_asignacion.data else None
                    )

                if area_id:
                    area = (
                        cliente.table("areas")
                        .select("id,oficina_id")
                        .eq("id", area_id)
                        .eq("oficina_id", oficina_id)
                        .eq("activo", True)
                        .limit(1)
                        .execute()
                    )

                    if not area.data:
                        raise ValueError(
                            "El área seleccionada no pertenece a esa oficina."
                        )

                    area_existente = (
                        cliente.table("asignaciones_areas")
                        .select("id")
                        .eq("usuario_id", usuario_id)
                        .eq("area_id", area_id)
                        .eq("activo", True)
                        .limit(1)
                        .execute()
                    )

                    if not area_existente.data:
                        cliente.table("asignaciones_areas").insert({
                            "usuario_id": usuario_id,
                            "area_id": area_id,
                            "cargo_id": cargo_id or None,
                            "asignado_por": propietario_id or None,
                            "activo": vinculacion_activa
                        }).execute()

                if permiso_id:
                    try:
                        perm_existe = (
                            cliente.table("asignaciones_permisos")
                            .select("id")
                            .eq("usuario_id", usuario_id)
                            .eq("permiso_id", permiso_id)
                            .limit(1)
                            .execute()
                        )
                        if perm_existe.data:
                            cliente.table("asignaciones_permisos").update({
                                "activo": True
                            }).eq("id", perm_existe.data[0]["id"]).execute()
                        else:
                            cliente.table("asignaciones_permisos").insert({
                                "usuario_id": usuario_id,
                                "permiso_id": permiso_id,
                                "activo": True
                            }).execute()
                    except Exception as error_perm:
                        print("AVISO PERMISO INDIVIDUAL:", repr(error_perm))

                registrar_auditoria(
                    modulo="organizacion",
                    accion="asignar_empleado",
                    entidad="asignaciones_oficinas",
                    entidad_id=asignacion_id,
                    oficina_id=oficina_id,
                    area_id=area_id or None,
                    descripcion=f"Empleado {usuario_id} actualizado en oficina {oficina_id} con rol {rol_id}.",
                    detalles={
                        "usuario_id": usuario_id,
                        "rol_id": rol_id,
                        "cargo_id": cargo_id or None,
                        "area_id": area_id or None,
                        "permiso_id": permiso_id or None,
                        "estado_vinculacion": estado_vinculacion
                    }
                )

                flash(
                    "Empleado asignado correctamente a su rol y oficina.",
                    "success"
                )

            elif accion == "crear_equipo":

                oficina_id = request.form.get("oficina_equipo", "").strip()
                area_id = request.form.get("area_equipo", "").strip()
                nombre_equipo = request.form.get("nombre_equipo", "").strip()
                descripcion = request.form.get("descripcion_equipo", "").strip()
                lider_id = request.form.get("lider_id", "").strip()

                if not oficina_id or not nombre_equipo:
                    raise ValueError(
                        "La oficina y el nombre del equipo son obligatorios."
                    )

                if area_id:
                    area = (
                        cliente.table("areas")
                        .select("id")
                        .eq("id", area_id)
                        .eq("oficina_id", oficina_id)
                        .eq("activo", True)
                        .limit(1)
                        .execute()
                    )

                    if not area.data:
                        raise ValueError(
                            "El área no corresponde a la oficina seleccionada."
                        )

                asignacion_lider = None
                if lider_id:
                    consulta_lider = (
                        cliente.table("asignaciones_oficinas")
                        .select("id")
                        .eq("usuario_id", lider_id)
                        .eq("oficina_id", oficina_id)
                        .eq("activo", True)
                        .limit(1)
                        .execute()
                    )

                    if not consulta_lider.data:
                        raise ValueError(
                            "El líder debe estar asignado primero a esa oficina."
                        )

                    asignacion_lider = consulta_lider.data[0]

                equipo = (
                    cliente.table("equipos_trabajo")
                    .insert({
                        "oficina_id": oficina_id,
                        "area_id": area_id or None,
                        "nombre": nombre_equipo,
                        "descripcion": descripcion or None,
                        "lider_usuario_id": lider_id or None,
                        "creado_por": propietario_id or None,
                        "activo": True
                    })
                    .execute()
                )

                if not equipo.data:
                    raise RuntimeError("No se pudo crear el equipo.")

                equipo_id = equipo.data[0]["id"]

                if lider_id and asignacion_lider:
                    cliente.table("integrantes_equipos").insert({
                        "equipo_id": equipo_id,
                        "usuario_id": lider_id,
                        "asignacion_oficina_id": asignacion_lider["id"],
                        "funcion_en_equipo": "LIDER",
                        "asignado_por": propietario_id or None,
                        "activo": True
                    }).execute()

                registrar_auditoria(
                    modulo="organizacion",
                    accion="crear_equipo",
                    entidad="equipos_trabajo",
                    entidad_id=equipo_id,
                    oficina_id=oficina_id,
                    area_id=area_id or None,
                    descripcion=f"Equipo de trabajo '{nombre_equipo}' creado."
                )

                flash("Equipo de trabajo creado correctamente.", "success")

            elif accion == "crear_oficina":
                nombre_oficina = " ".join((request.form.get("nombre_oficina") or "").strip().split())
                desc_oficina = " ".join((request.form.get("descripcion_oficina") or "").strip().split())
                oficina_padre_id = (request.form.get("oficina_padre_id") or "").strip() or None
                nivel_raw = (request.form.get("nivel_jerarquico") or "2").strip()
                try:
                    nivel_val = int(nivel_raw)
                except (TypeError, ValueError):
                    nivel_val = 2

                if len(nombre_oficina) < 2:
                    raise ValueError("Indica el nombre de la oficina.")

                r_of = (
                    cliente.table("oficinas")
                    .insert({
                        "nombre": nombre_oficina,
                        "descripcion": desc_oficina or None,
                        "oficina_padre_id": oficina_padre_id,
                        "nivel_jerarquico": nivel_val,
                        "activo": True
                    })
                    .execute()
                )
                of_id = r_of.data[0]["id"] if r_of.data else None
                registrar_auditoria(
                    modulo="organizacion",
                    accion="crear_oficina",
                    entidad="oficinas",
                    entidad_id=of_id,
                    oficina_id=of_id,
                    descripcion=f"Oficina creada: {nombre_oficina}."
                )
                flash("Oficina creada correctamente.", "success")

            elif accion == "crear_area":
                oficina_id_area = (request.form.get("oficina_area") or "").strip()
                nombre_area = " ".join((request.form.get("nombre_area") or "").strip().split())
                desc_area = " ".join((request.form.get("descripcion_area") or "").strip().split())
                if not oficina_id_area or len(nombre_area) < 2:
                    raise ValueError("Selecciona la oficina y el nombre del área.")

                r_ar = (
                    cliente.table("areas")
                    .insert({
                        "oficina_id": oficina_id_area,
                        "nombre": nombre_area,
                        "descripcion": desc_area or None,
                        "activo": True
                    })
                    .execute()
                )
                ar_id = r_ar.data[0]["id"] if r_ar.data else None
                registrar_auditoria(
                    modulo="organizacion",
                    accion="crear_area",
                    entidad="areas",
                    entidad_id=ar_id,
                    oficina_id=oficina_id_area,
                    area_id=ar_id,
                    descripcion=f"Área creada: {nombre_area}."
                )
                flash("Área creada correctamente.", "success")

            elif accion == "crear_cargo":
                nombre_cargo = " ".join((request.form.get("nombre_cargo") or "").strip().split())
                desc_cargo = " ".join((request.form.get("descripcion_cargo") or "").strip().split())
                nivel_cargo_raw = (request.form.get("nivel_jerarquico_cargo") or "1").strip()
                oficina_vinculo = (request.form.get("oficina_cargo_id") or "").strip()
                es_resp = bool(request.form.get("es_cargo_responsable"))
                try:
                    nivel_cargo = int(nivel_cargo_raw)
                except (TypeError, ValueError):
                    nivel_cargo = 1

                if len(nombre_cargo) < 2:
                    raise ValueError("Indica el nombre del cargo.")

                r_cg = (
                    cliente.table("cargos")
                    .insert({
                        "nombre": nombre_cargo,
                        "descripcion": desc_cargo or None,
                        "nivel_jerarquico": nivel_cargo,
                        "activo": True
                    })
                    .execute()
                )
                cg_id = r_cg.data[0]["id"] if r_cg.data else None
                if cg_id and oficina_vinculo:
                    cliente.table("oficinas_cargos").insert({
                        "oficina_id": oficina_vinculo,
                        "cargo_id": cg_id,
                        "es_cargo_responsable": es_resp,
                        "activo": True
                    }).execute()

                registrar_auditoria(
                    modulo="organizacion",
                    accion="crear_cargo",
                    entidad="cargos",
                    entidad_id=cg_id,
                    oficina_id=oficina_vinculo or None,
                    descripcion=f"Cargo creado: {nombre_cargo}."
                )
                flash("Cargo creado correctamente.", "success")

            else:
                raise ValueError("Acción no reconocida.")

        except Exception as error:
            print(
                "ERROR CENTRO DE PERSONAL:",
                type(error).__name__,
                repr(error)
            )
            flash(str(error), "error")

        return redirect(url_for("admin_centro_personal"))

    empleados = []
    roles = []
    oficinas = []
    cargos = []
    areas = []
    asignaciones = []
    equipos = []
    permisos_catalogo = []

    try:
        empleados = (
            cliente.table("perfiles")
            .select("usuario_id,nombre_completo,correo,telefono,rol_id,activo")
            .order("nombre_completo")
            .execute()
        ).data or []

        roles = (
            cliente.table("roles")
            .select("id,nombre,descripcion")
            .order("nombre")
            .execute()
        ).data or []

        roles = [
            r for r in roles
            if r.get("nombre", "").lower() != "cliente"
        ]

        oficinas = (
            cliente.table("oficinas")
            .select("id,nombre,descripcion,activo")
            .eq("activo", True)
            .order("nombre")
            .execute()
        ).data or []

        cargos = (
            cliente.table("cargos")
            .select("id,nombre,descripcion,activo")
            .eq("activo", True)
            .order("nombre")
            .execute()
        ).data or []

        areas = (
            cliente.table("areas")
            .select("id,oficina_id,nombre,descripcion")
            .eq("activo", True)
            .order("nombre")
            .execute()
        ).data or []

        asignaciones = (
            cliente.table("asignaciones_oficinas")
            .select("usuario_id,oficina_id,cargo_id,es_principal")
            .eq("activo", True)
            .execute()
        ).data or []

        equipos = (
            cliente.table("equipos_trabajo")
            .select("id,nombre,oficina_id,area_id,lider_usuario_id,activo")
            .eq("activo", True)
            .order("nombre")
            .execute()
        ).data or []

        try:
            permisos_catalogo = (
                cliente.table("permisos")
                .select("id,codigo,descripcion")
                .order("codigo")
                .execute()
            ).data or []
        except Exception:
            permisos_catalogo = []

    except Exception as error:
        print(
            "ERROR AL CARGAR DATOS DEL CENTRO DE PERSONAL:",
            type(error).__name__,
            repr(error)
        )
        flash(
            "No fue posible cargar todos los datos del centro de control.",
            "error"
        )

    return render_template(
        "admin/centro_personal.html",
        empleados=empleados,
        roles=roles,
        oficinas=oficinas,
        cargos=cargos,
        areas=areas,
        asignaciones=asignaciones,
        equipos=equipos,
        permisos_catalogo=permisos_catalogo,
        csrf_token=generar_token_csrf()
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

        accion_usuario = (request.form.get("accion_usuario") or "crear").strip()
        cliente_admin = crear_cliente_admin()
        propietario_id = str(session.get("usuario_id") or "")

        if accion_usuario == "cambiar_estado":
            uid_objetivo = (request.form.get("usuario_id") or "").strip()
            nuevo_estado = (request.form.get("estado") or "activo").strip().lower() == "activo"
            if not uid_objetivo:
                flash("Usuario no válido.", "error")
                return redirect(url_for("admin_usuarios"))
            try:
                cliente_admin.table("perfiles").update({
                    "activo": nuevo_estado,
                    "updated_at": datetime.now().isoformat()
                }).eq("usuario_id", uid_objetivo).execute()
                registrar_auditoria(
                    modulo="usuarios",
                    accion="cambiar_estado",
                    entidad="perfiles",
                    entidad_id=uid_objetivo,
                    descripcion=f"Estado de usuario {uid_objetivo} cambiado a {'activo' if nuevo_estado else 'inactivo'}."
                )
                flash("Estado del usuario actualizado.", "success")
            except Exception as error:
                print("ERROR CAMBIAR ESTADO USUARIO:", repr(error))
                flash("No fue posible actualizar el estado del usuario.", "error")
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

        rol_id_form = (request.form.get("rol_id") or "").strip()
        oficina_id_form = (request.form.get("oficina_id") or "").strip()
        area_id_form = (request.form.get("area_id") or "").strip()
        cargo_id_form = (request.form.get("cargo_id") or "").strip()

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
            rol_asignado_id = None
            nombre_rol_asignado = "empleado"

            if rol_id_form:
                r_sel = (
                    cliente_admin.table("roles")
                    .select("id,nombre")
                    .eq("id", rol_id_form)
                    .limit(1)
                    .execute()
                )
                if not r_sel.data or r_sel.data[0]["nombre"].lower() == "cliente":
                    raise ValueError("Rol seleccionado no válido para personal interno.")
                rol_asignado_id = r_sel.data[0]["id"]
                nombre_rol_asignado = r_sel.data[0]["nombre"]
            else:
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

                rol_asignado_id = roles_empleado[0]["id"]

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
                "rol_id": rol_asignado_id,
                "activo": True,
                "updated_at": datetime.now().isoformat()
            }

            cliente_admin.table("perfiles").upsert(
                datos_perfil,
                on_conflict="usuario_id"
            ).execute()

            if oficina_id_form:
                cliente_admin.table("asignaciones_oficinas").insert({
                    "usuario_id": usuario_creado_id,
                    "oficina_id": oficina_id_form,
                    "cargo_id": cargo_id_form or None,
                    "asignado_por": propietario_id or None,
                    "es_principal": True,
                    "activo": True
                }).execute()

            if area_id_form:
                cliente_admin.table("asignaciones_areas").insert({
                    "usuario_id": usuario_creado_id,
                    "area_id": area_id_form,
                    "cargo_id": cargo_id_form or None,
                    "asignado_por": propietario_id or None,
                    "activo": True
                }).execute()

            registrar_auditoria(
                modulo="usuarios",
                accion="crear_empleado",
                entidad="perfiles",
                entidad_id=usuario_creado_id,
                oficina_id=oficina_id_form or None,
                area_id=area_id_form or None,
                descripcion=f"Empleado '{nombre}' ({email}) creado con rol {nombre_rol_asignado}."
            )

            print("=" * 60)
            print("EMPLEADO REGISTRADO CORRECTAMENTE")
            print("ID:", usuario_creado_id)
            print("CORREO:", email)
            print("ROL:", nombre_rol_asignado)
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

    roles_internos = []
    oficinas = []
    areas = []
    cargos = []
    empleados = []

    try:
        cliente_admin = crear_cliente_admin()

        roles_todos = (
            cliente_admin.table("roles")
            .select("id,nombre")
            .order("nombre")
            .execute()
        ).data or []
        roles_internos = [r for r in roles_todos if (r.get("nombre") or "").lower() != "cliente"]

        oficinas = (
            cliente_admin.table("oficinas")
            .select("id,nombre")
            .eq("activo", True)
            .order("nombre")
            .execute()
        ).data or []

        areas = (
            cliente_admin.table("areas")
            .select("id,oficina_id,nombre")
            .eq("activo", True)
            .order("nombre")
            .execute()
        ).data or []

        cargos = (
            cliente_admin.table("cargos")
            .select("id,nombre")
            .eq("activo", True)
            .order("nombre")
            .execute()
        ).data or []

        respuesta_rol = (
            cliente_admin.table("roles")
            .select("id,nombre")
            .eq("nombre", "empleado")
            .limit(1)
            .execute()
        )

        roles_empleado = respuesta_rol.data or []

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
        roles_internos=roles_internos,
        oficinas=oficinas,
        areas=areas,
        cargos=cargos,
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