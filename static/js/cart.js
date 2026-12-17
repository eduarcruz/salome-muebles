
(function () {
    "use strict";

    const STORAGE_KEY = "salome_muebles_carrito";
    const SERVER_CART_KEY = "salome_muebles_carrito_espejo_servidor";
    const API_CARRITO = "/api/carrito";

    // null: todavía no sabemos si hay un cliente autenticado.
    // true: el carrito se sincroniza con Supabase.
    // false: se conserva el carrito local del visitante.
    let usarServidor = null;
    let tokenCSRF = "";
    let inicializacionEnCurso = null;
    let operacionEnCurso = false;

    function obtenerCarrito() {
        try {
            const datos = JSON.parse(localStorage.getItem(STORAGE_KEY));
            return Array.isArray(datos) ? datos : [];
        } catch (error) {
            console.error("No se pudo leer el carrito:", error);
            return [];
        }
    }

    function guardarCarrito(carrito) {
        localStorage.setItem(STORAGE_KEY, JSON.stringify(carrito));

        actualizarContador();

        window.dispatchEvent(new CustomEvent("salome:carrito-actualizado", {
            detail: { carrito: carrito }
        }));
    }

    function normalizarPrecio(precio) {
        if (typeof precio === "number") {
            return Number.isFinite(precio) && precio >= 0 ? precio : null;
        }

        if (typeof precio === "string") {
            const limpio = precio
                .replace(/[^\d.,]/g, "")
                .replace(/\./g, "")
                .replace(",", ".");

            const numero = Number(limpio);

            return Number.isFinite(numero) && numero >= 0
                ? numero
                : null;
        }

        return null;
    }

    function actualizarContador() {
        const contador = document.getElementById("cartCount");

        if (!contador) return;

        const total = obtenerCarrito().reduce(function (suma, item) {
            return suma + (parseInt(item.cantidad, 10) || 0);
        }, 0);

        contador.textContent = total;
        contador.setAttribute(
            "aria-label",
            total + " productos en el carrito"
        );
    }

    function generarClave(item) {
        return [
            item.id,
            item.acabado || "",
            item.material || "",
            item.color || ""
        ].join("::");
    }

    function normalizarCantidad(cantidad) {
        return Math.max(
            1,
            Math.min(99, parseInt(cantidad, 10) || 1)
        );
    }

    function crearProductoLocal(producto) {
        const precio = normalizarPrecio(producto.precio);

        if (precio === null) return null;

        return {
            id: String(producto.id),
            nombre: String(producto.nombre || "Mueble Salomé"),
            referencia: String(producto.referencia || ""),
            precio: precio,
            cantidad: normalizarCantidad(producto.cantidad),
            acabado: String(producto.acabado || ""),
            material: String(producto.material || ""),
            color: String(producto.color || ""),
            imagen: String(producto.imagen || ""),
            tipo: producto.tipo === "ambiente" ? "ambiente" : "producto",
            item_id: producto.item_id ? String(producto.item_id) : null
        };
    }

    function aplicarItemsServidor(items) {
        const carrito = (Array.isArray(items) ? items : []).map(function (item) {
            return {
                id: String(item.id),
                nombre: String(item.nombre || "Mueble Salomé"),
                referencia: String(item.referencia || ""),
                precio: normalizarPrecio(item.precio) ?? 0,
                cantidad: normalizarCantidad(item.cantidad),
                acabado: String(item.acabado || ""),
                material: String(item.material || ""),
                color: String(item.color || ""),
                imagen: String(item.imagen || ""),
                tipo: item.tipo === "ambiente" ? "ambiente" : "producto",
                item_id: item.item_id ? String(item.item_id) : null,
                stock: Number.isFinite(Number(item.stock))
                    ? Number(item.stock)
                    : null
            };
        });

        // Indicamos que localStorage contiene una copia del carrito
        // que ya pertenece al servidor. No debe volver a importarse.
        localStorage.setItem(SERVER_CART_KEY, "true");

        guardarCarrito(carrito);
        renderizarCarrito();

        return carrito;
    }

    async function leerRespuesta(respuesta) {
        let datos = {};

        try {
            datos = await respuesta.json();
        } catch (error) {
            datos = {};
        }

        if (!respuesta.ok || datos.ok === false) {
            const error = new Error(
                datos.error ||
                "No fue posible completar la operación del carrito."
            );

            error.status = respuesta.status;

            throw error;
        }

        return datos;
    }

    async function solicitarAPI(url, opciones) {
        const configuracion = Object.assign({
            method: "GET",
            credentials: "same-origin",
            headers: {
                "Accept": "application/json"
            }
        }, opciones || {});

        configuracion.headers = Object.assign(
            {},
            configuracion.headers || {}
        );

        if (configuracion.method !== "GET") {
            configuracion.headers["Content-Type"] = "application/json";

            if (tokenCSRF) {
                configuracion.headers["X-CSRF-Token"] = tokenCSRF;
            }
        }

        const respuesta = await fetch(url, configuracion);

        return leerRespuesta(respuesta);
    }

    async function enviarProductoServidor(producto, cantidad) {
        const datos = await solicitarAPI(API_CARRITO + "/items", {
            method: "POST",
            body: JSON.stringify({
                producto_id: producto.id,
                cantidad: normalizarCantidad(cantidad),
                acabado: producto.acabado || "",
                material: producto.material || "",
                color: producto.color || ""
            })
        });

        if (Array.isArray(datos.items)) {
            aplicarItemsServidor(datos.items);
        }

        return datos;
    }

    async function inicializarCarritoServidor() {
        if (inicializacionEnCurso) {
            return inicializacionEnCurso;
        }

        inicializacionEnCurso = (async function () {
            try {
                // Primero comprobamos la sesión y consultamos el servidor.
                const datos = await solicitarAPI(API_CARRITO, {
                    method: "GET"
                });

                tokenCSRF = String(datos.csrf_token || "");
                usarServidor = true;

                // CORRECCIÓN:
                // Si localStorage ya es un espejo del carrito de Supabase,
                // no volvemos a enviar sus productos.
                const carritoYaEspejoServidor =
                    localStorage.getItem(SERVER_CART_KEY) === "true";

                if (!carritoYaEspejoServidor) {
                    // Solo incorporamos productos locales cuando todavía
                    // no se habían sincronizado con la cuenta.
                    const carritoLocal = obtenerCarrito();

                    for (const item of carritoLocal) {
                        try {
                            await enviarProductoServidor(
                                item,
                                item.cantidad
                            );
                        } catch (error) {
                            console.warn(
                                "No se pudo sincronizar un artículo local:",
                                error.message
                            );
                        }
                    }
                }

                // Consultamos nuevamente para mostrar la versión definitiva
                // del carrito almacenado en Supabase.
                const actualizado = await solicitarAPI(API_CARRITO, {
                    method: "GET"
                });

                tokenCSRF = String(
                    actualizado.csrf_token || tokenCSRF
                );

                aplicarItemsServidor(actualizado.items || []);

            } catch (error) {
                if (error.status === 401 || error.status === 403) {
                    usarServidor = false;
                } else {
                    usarServidor = false;

                    console.warn(
                        "El carrito continuará en este dispositivo:",
                        error.message
                    );
                }
            }
        })();

        try {
            await inicializacionEnCurso;
        } finally {
            inicializacionEnCurso = null;
        }
    }

    function agregarAlCarrito(producto) {
        if (!producto || !producto.id) {
            alert("No se puede agregar un producto sin referencia.");
            return false;
        }

        const nuevo = crearProductoLocal(producto);

        if (!nuevo) {
            alert("El producto no tiene un precio válido registrado.");
            return false;
        }

        const carrito = obtenerCarrito();
        const clave = generarClave(nuevo);

        const existente = carrito.find(function (item) {
            return generarClave(item) === clave;
        });

        if (existente) {
            existente.cantidad = Math.min(
                99,
                existente.cantidad + nuevo.cantidad
            );
        } else {
            carrito.push(nuevo);
        }

        guardarCarrito(carrito);
        renderizarCarrito();

        if (usarServidor === true) {
            enviarProductoServidor(
                nuevo,
                nuevo.cantidad
            ).catch(function (error) {
                alert(
                    error.message ||
                    "No fue posible guardar el producto en tu cuenta."
                );
            });
        }

        alert("Producto agregado al carrito.");

        return true;
    }

    async function cambiarCantidad(clave, cantidad) {
        const carrito = obtenerCarrito();

        const item = carrito.find(function (producto) {
            return generarClave(producto) === clave;
        });

        if (!item) return;

        const nuevaCantidad = normalizarCantidad(cantidad);

        if (usarServidor === true && item.item_id) {
            try {
                const datos = await solicitarAPI(
                    API_CARRITO + "/items/" +
                    encodeURIComponent(item.item_id),
                    {
                        method: "PATCH",
                        body: JSON.stringify({
                            cantidad: nuevaCantidad
                        })
                    }
                );

                aplicarItemsServidor(datos.items || []);

            } catch (error) {
                alert(
                    error.message ||
                    "No fue posible actualizar la cantidad."
                );
            }

            return;
        }

        item.cantidad = nuevaCantidad;

        guardarCarrito(carrito);
        renderizarCarrito();
    }

    async function eliminarProducto(clave) {
        const carrito = obtenerCarrito();

        const item = carrito.find(function (producto) {
            return generarClave(producto) === clave;
        });

        if (!item) return;

        if (usarServidor === true && item.item_id) {
            try {
                const datos = await solicitarAPI(
                    API_CARRITO + "/items/" +
                    encodeURIComponent(item.item_id),
                    {
                        method: "DELETE"
                    }
                );

                aplicarItemsServidor(datos.items || []);

            } catch (error) {
                alert(
                    error.message ||
                    "No fue posible eliminar el producto."
                );
            }

            return;
        }

        guardarCarrito(
            carrito.filter(function (producto) {
                return generarClave(producto) !== clave;
            })
        );

        renderizarCarrito();
    }

    async function vaciarCarrito() {
        if (usarServidor === true) {
            try {
                const datos = await solicitarAPI(
                    API_CARRITO,
                    {
                        method: "DELETE"
                    }
                );

                aplicarItemsServidor(datos.items || []);

            } catch (error) {
                alert(
                    error.message ||
                    "No fue posible vaciar tu carrito de la cuenta."
                );
            }

            return;
        }

        guardarCarrito([]);
        renderizarCarrito();
    }

    function formatoCOP(valor) {
        return new Intl.NumberFormat("es-CO", {
            style: "currency",
            currency: "COP",
            maximumFractionDigits: 0
        }).format(valor);
    }

    function escaparHTML(valor) {
        return String(valor).replace(/[&<>"']/g, function (caracter) {
            const equivalencias = {
                "&": "&amp;",
                "<": "&lt;",
                ">": "&gt;",
                '"': "&quot;",
                "'": "&#039;"
            };

            return equivalencias[caracter];
        });
    }

    function renderizarCarrito() {
        const contenedor = document.getElementById("cartItems");

        if (!contenedor) return;

        const carrito = obtenerCarrito();

        const subtotal = carrito.reduce(function (suma, item) {
            return suma +
                (Number(item.precio) || 0) *
                (Number(item.cantidad) || 0);
        }, 0);

        const subtotalElemento =
            document.getElementById("cartSubtotal");

        const totalElemento =
            document.getElementById("cartTotal");

        const cantidadElemento =
            document.getElementById("cartItemCount");

        const botonCheckout =
            document.getElementById("cartCheckout");

        if (subtotalElemento) {
            subtotalElemento.textContent = formatoCOP(subtotal);
        }

        if (totalElemento) {
            totalElemento.textContent = formatoCOP(subtotal);
        }

        if (cantidadElemento) {
            cantidadElemento.textContent = carrito.reduce(
                function (suma, item) {
                    return suma + (Number(item.cantidad) || 0);
                },
                0
            );
        }

        if (botonCheckout) {
            botonCheckout.disabled = carrito.length === 0;
        }

        if (carrito.length === 0) {
            contenedor.innerHTML = `
                <div class="cart-empty">
                    <div class="cart-empty-icon">🛋️</div>
                    <h2>Tu carrito está esperando</h2>
                    <p>Descubre nuestros muebles y encuentra las piezas ideales para tu hogar.</p>
                    <a href="/catalogo" class="cart-continue">
                        Explorar colección
                    </a>
                </div>
            `;

            return;
        }

        contenedor.innerHTML = carrito.map(function (item) {
            const clave = escaparHTML(generarClave(item));

            const imagen = item.imagen
                ? `<img src="${escaparHTML(item.imagen)}" alt="${escaparHTML(item.nombre)}">`
                : `<div class="cart-no-image">SALOMÉ</div>`;

            return `
                <article class="cart-item">
                    <div class="cart-item-image">
                        ${imagen}
                    </div>

                    <div class="cart-item-info">
                        <span class="cart-item-reference">
                            ${escaparHTML(
                item.referencia || "Salomé Muebles"
            )}
                        </span>

                        <h3>${escaparHTML(item.nombre)}</h3>

                        ${item.acabado
                    ? `<p>Acabado: ${escaparHTML(item.acabado)}</p>`
                    : ""
                }

                        ${item.material
                    ? `<p>Material: ${escaparHTML(item.material)}</p>`
                    : ""
                }

                        ${item.color
                    ? `<p>Color: ${escaparHTML(item.color)}</p>`
                    : ""
                }

                        <strong class="cart-item-price">
                            ${formatoCOP(item.precio)}
                        </strong>

                        <div class="cart-item-actions">
                            <div class="cart-quantity">
                                <button
                                    type="button"
                                    data-action="minus"
                                    data-key="${clave}"
                                    aria-label="Disminuir cantidad"
                                >−</button>

                                <span>${item.cantidad}</span>

                                <button
                                    type="button"
                                    data-action="plus"
                                    data-key="${clave}"
                                    aria-label="Aumentar cantidad"
                                >+</button>
                            </div>

                            <button
                                type="button"
                                class="cart-remove"
                                data-action="remove"
                                data-key="${clave}"
                            >
                                Eliminar
                            </button>
                        </div>
                    </div>

                    <div class="cart-item-subtotal">
                        ${formatoCOP(item.precio * item.cantidad)}
                    </div>
                </article>
            `;
        }).join("");
    }

    document.addEventListener("click", function (event) {
        const boton = event.target.closest("[data-action]");

        if (!boton) return;

        const accion = boton.dataset.action;
        const clave = boton.dataset.key;

        if (!clave || operacionEnCurso) return;

        const item = obtenerCarrito().find(function (producto) {
            return generarClave(producto) === clave;
        });

        if (!item) return;

        if (accion === "minus") {
            operacionEnCurso = true;

            Promise.resolve(
                cambiarCantidad(clave, item.cantidad - 1)
            ).finally(function () {
                operacionEnCurso = false;
            });

        } else if (accion === "plus") {
            operacionEnCurso = true;

            Promise.resolve(
                cambiarCantidad(clave, item.cantidad + 1)
            ).finally(function () {
                operacionEnCurso = false;
            });

        } else if (accion === "remove") {
            operacionEnCurso = true;

            Promise.resolve(
                eliminarProducto(clave)
            ).finally(function () {
                operacionEnCurso = false;
            });
        }
    });

    function iniciarCarrito() {
        actualizarContador();
        renderizarCarrito();

        const vaciar = document.getElementById("emptyCart");

        if (vaciar) {
            vaciar.addEventListener("click", function () {
                if (
                    confirm(
                        "¿Deseas eliminar todos los productos del carrito?"
                    )
                ) {
                    vaciarCarrito();
                }
            });
        }

        const continuarCompra =
            document.getElementById("cartCheckout");

        if (continuarCompra) {
            continuarCompra.addEventListener("click", function () {
                if (continuarCompra.disabled) return;

                const productos = obtenerCarrito();

                if (!productos.length) {
                    alert(
                        "Agrega al menos un producto antes de continuar con la compra."
                    );

                    renderizarCarrito();

                    return;
                }

                window.location.assign("/checkout");
            });
        }

        inicializarCarritoServidor();
    }

    if (document.readyState === "loading") {
        document.addEventListener(
            "DOMContentLoaded",
            iniciarCarrito
        );
    } else {
        iniciarCarrito();
    }

    window.agregarAlCarrito = agregarAlCarrito;
    window.obtenerCarritoSalome = obtenerCarrito;
    window.vaciarCarritoSalome = vaciarCarrito;
    window.renderizarCarritoSalome = renderizarCarrito;

})();
