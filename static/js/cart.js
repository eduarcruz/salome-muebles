
(function () {
    "use strict";

    const STORAGE_KEY = "salome_muebles_carrito";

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
            const limpio = precio.replace(/[^\d.,]/g, "").replace(/\./g, "").replace(",", ".");
            const numero = Number(limpio);
            return Number.isFinite(numero) && numero >= 0 ? numero : null;
        }

        return null;
    }

    function actualizarContador() {
        const contador = document.getElementById("cartCount");
        if (!contador) return;

        const total = obtenerCarrito().reduce(function (suma, item) {
            return suma + item.cantidad;
        }, 0);

        contador.textContent = total;
        contador.setAttribute("aria-label", total + " productos en el carrito");
    }

    function generarClave(item) {
        return [
            item.id,
            item.acabado || "",
            item.material || "",
            item.color || ""
        ].join("::");
    }

    function agregarAlCarrito(producto) {
        if (!producto || !producto.id) {
            alert("No se puede agregar un producto sin referencia.");
            return false;
        }

        const precio = normalizarPrecio(producto.precio);

        if (precio === null) {
            alert("El producto no tiene un precio válido registrado.");
            return false;
        }

        const cantidad = Math.max(1, Math.min(99, parseInt(producto.cantidad, 10) || 1));

        const nuevo = {
            id: String(producto.id),
            nombre: String(producto.nombre || "Mueble Salomé"),
            referencia: String(producto.referencia || ""),
            precio: precio,
            cantidad: cantidad,
            acabado: String(producto.acabado || ""),
            material: String(producto.material || ""),
            color: String(producto.color || ""),
            imagen: String(producto.imagen || ""),
            tipo: producto.tipo === "ambiente" ? "ambiente" : "producto"
        };

        const carrito = obtenerCarrito();
        const clave = generarClave(nuevo);

        const existente = carrito.find(function (item) {
            return generarClave(item) === clave;
        });

        if (existente) {
            existente.cantidad = Math.min(99, existente.cantidad + cantidad);
        } else {
            carrito.push(nuevo);
        }

        guardarCarrito(carrito);

        alert("Producto agregado al carrito.");
        return true;
    }

    function cambiarCantidad(clave, cantidad) {
        const carrito = obtenerCarrito();
        const item = carrito.find(function (producto) {
            return generarClave(producto) === clave;
        });

        if (!item) return;

        item.cantidad = Math.max(1, Math.min(99, parseInt(cantidad, 10) || 1));
        guardarCarrito(carrito);
        renderizarCarrito();
    }

    function eliminarProducto(clave) {
        const carrito = obtenerCarrito().filter(function (item) {
            return generarClave(item) !== clave;
        });

        guardarCarrito(carrito);
        renderizarCarrito();
    }

    function vaciarCarrito() {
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
            return suma + item.precio * item.cantidad;
        }, 0);

        const subtotalElemento = document.getElementById("cartSubtotal");
        const totalElemento = document.getElementById("cartTotal");
        const cantidadElemento = document.getElementById("cartItemCount");
        const botonCheckout = document.getElementById("cartCheckout");

        if (subtotalElemento) subtotalElemento.textContent = formatoCOP(subtotal);
        if (totalElemento) totalElemento.textContent = formatoCOP(subtotal);
        if (cantidadElemento) {
            cantidadElemento.textContent = carrito.reduce(function (suma, item) {
                return suma + item.cantidad;
            }, 0);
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
                    <a href="/catalogo" class="cart-continue">Explorar colección</a>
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
                    <div class="cart-item-image">${imagen}</div>

                    <div class="cart-item-info">
                        <span class="cart-item-reference">
                            ${escaparHTML(item.referencia || "Salomé Muebles")}
                        </span>

                        <h3>${escaparHTML(item.nombre)}</h3>

                        ${item.acabado ? `<p>Acabado: ${escaparHTML(item.acabado)}</p>` : ""}
                        ${item.material ? `<p>Material: ${escaparHTML(item.material)}</p>` : ""}
                        ${item.color ? `<p>Color: ${escaparHTML(item.color)}</p>` : ""}

                        <strong class="cart-item-price">
                            ${formatoCOP(item.precio)}
                        </strong>

                        <div class="cart-item-actions">
                            <div class="cart-quantity">
                                <button type="button" data-action="minus"
                                    data-key="${clave}" aria-label="Disminuir cantidad">−</button>
                                <span>${item.cantidad}</span>
                                <button type="button" data-action="plus"
                                    data-key="${clave}" aria-label="Aumentar cantidad">+</button>
                            </div>

                            <button type="button" class="cart-remove"
                                data-action="remove" data-key="${clave}">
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
        if (!clave) return;

        const item = obtenerCarrito().find(function (producto) {
            return generarClave(producto) === clave;
        });

        if (!item) return;

        if (accion === "minus") {
            cambiarCantidad(clave, item.cantidad - 1);
        } else if (accion === "plus") {
            cambiarCantidad(clave, item.cantidad + 1);
        } else if (accion === "remove") {
            eliminarProducto(clave);
        }
    });

    document.addEventListener("DOMContentLoaded", function () {
        actualizarContador();
        renderizarCarrito();

        const vaciar = document.getElementById("emptyCart");
        if (vaciar) {
            vaciar.addEventListener("click", function () {
                if (confirm("¿Deseas eliminar todos los productos del carrito?")) {
                    vaciarCarrito();
                }
            });
        }
    });

    window.agregarAlCarrito = agregarAlCarrito;
    window.obtenerCarritoSalome = obtenerCarrito;
    window.vaciarCarritoSalome = vaciarCarrito;
    window.renderizarCarritoSalome = renderizarCarrito;

})();
