"use strict";

/* =========================================================
   SALOMÉ MUEBLES
   CONFIGURADOR DE MUEBLES PERSONALIZADOS
   Archivo: static/js/configurator.js

   Funciones:
   - Identificar exclusivamente el formulario de personalización.
   - Preparar y reconocer los campos del configurador.
   - Validar las dimensiones del mueble.
   - Mostrar un resumen actualizado del diseño.
   - Mejorar la experiencia con teclado y lectores de pantalla.
   - Evitar interferencias con otros formularios de la tienda.
========================================================= */

(function () {

    document.addEventListener("DOMContentLoaded", iniciarConfigurador);


    /* =====================================================
       INICIAR CONFIGURADOR
    ===================================================== */

    function iniciarConfigurador() {

        const formulario = document.getElementById("personalizarForm");

        if (!formulario) return;

        const botonEnviar = formulario.querySelector(
            'button[type="submit"]'
        );

        if (!botonEnviar) return;

        const campos = obtenerCampos(formulario);

        if (!campos) return;

        prepararCampos(campos);

        crearResumen(formulario);

        actualizarResumen(campos);

        registrarEventos(campos);

        formulario.addEventListener("submit", validarFormulario);

    }


    /* =====================================================
       OBTENER LOS CAMPOS
    ===================================================== */

    function obtenerCampos(formulario) {

        const campos = {

            tipo: formulario.querySelector('[name="tipo_mueble"]'),

            madera: formulario.querySelector('[name="madera_preferida"]'),

            ancho: formulario.querySelector('[name="ancho"]'),

            profundidad: formulario.querySelector('[name="profundidad"]'),

            alto: formulario.querySelector('[name="alto"]'),

            detalles: formulario.querySelector('[name="detalles"]')

        };

        const obligatorios = [
            campos.tipo,
            campos.madera,
            campos.ancho,
            campos.profundidad,
            campos.alto
        ];

        if (obligatorios.some(campo => !campo)) {

            console.warn(
                "Salomé Muebles: faltan campos obligatorios en el configurador."
            );

            return null;

        }

        return campos;

    }


    /* =====================================================
       PREPARAR LOS CAMPOS
    ===================================================== */

    function prepararCampos(campos) {

        campos.tipo.required = true;

        campos.madera.required = true;

        const dimensiones = [
            campos.ancho,
            campos.profundidad,
            campos.alto
        ];

        dimensiones.forEach(campo => {

            campo.type = "number";

            campo.min = "1";

            campo.max = "1000";

            campo.step = "0.1";

            campo.required = true;

        });

        if (campos.detalles) {

            campos.detalles.maxLength = 2000;

        }

    }


    /* =====================================================
       REGISTRAR EVENTOS
    ===================================================== */

    function registrarEventos(campos) {

        Object.values(campos).forEach(campo => {

            if (!campo) return;

            campo.addEventListener("input", function () {

                limpiarError(campo);

                actualizarResumen(campos);

            });

            campo.addEventListener("change", function () {

                limpiarError(campo);

                actualizarResumen(campos);

            });

        });

    }


    /* =====================================================
       VALIDAR FORMULARIO
    ===================================================== */

    function validarFormulario(event) {

        const formulario = event.currentTarget;

        const campos = obtenerCampos(formulario);

        if (!campos) {

            event.preventDefault();

            return;

        }

        let dimensionesValidas = true;

        const dimensiones = [
            campos.ancho,
            campos.profundidad,
            campos.alto
        ];

        dimensiones.forEach(campo => {

            const valor = Number(campo.value);

            if (
                campo.value.trim() === "" ||
                !Number.isFinite(valor) ||
                valor <= 0 ||
                valor > 1000
            ) {

                campo.setCustomValidity(
                    "Ingresa una medida mayor que 0 y no superior a 1000 cm."
                );

                dimensionesValidas = false;

            } else {

                campo.setCustomValidity("");

            }

        });

        if (!dimensionesValidas || !formulario.checkValidity()) {

            event.preventDefault();

            formulario.reportValidity();

            return;

        }

        /*
         * El formulario continúa su envío normal a Flask.
         *
         * La recepción, validación en servidor y almacenamiento
         * de la solicitud deben estar implementados en la ruta
         * que procesa este formulario.
         */

    }


    /* =====================================================
       LIMPIAR ERRORES
    ===================================================== */

    function limpiarError(campo) {

        campo.setCustomValidity("");

    }


    /* =====================================================
       CREAR RESUMEN DEL DISEÑO
    ===================================================== */

    function crearResumen(formulario) {

        if (document.getElementById("salomeConfigSummary")) {

            return;

        }

        const resumen = document.createElement("section");

        resumen.id = "salomeConfigSummary";

        resumen.className = "salome-config-summary";

        resumen.setAttribute("aria-live", "polite");

        resumen.setAttribute("aria-atomic", "true");

        resumen.setAttribute(
            "aria-label",
            "Resumen de tu diseño personalizado"
        );

        resumen.style.cssText = `
            margin-top: 25px;
            padding: 20px;
            background: rgba(182, 154, 120, 0.10);
            border: 1px solid rgba(182, 154, 120, 0.35);
            border-radius: 8px;
            color: inherit;
        `;

        resumen.innerHTML = `

            <h3 style="
                margin: 0 0 15px;
                font-family: 'Cormorant Garamond', serif;
                font-size: 24px;
            ">
                Resumen de tu diseño
            </h3>

            <p>
                <strong>Tipo de mueble:</strong>
                <span data-summary="tipo">Pendiente</span>
            </p>

            <p>
                <strong>Madera:</strong>
                <span data-summary="madera">Pendiente</span>
            </p>

            <p>
                <strong>Dimensiones:</strong>
                <span data-summary="dimensiones">Pendientes</span>
            </p>

            <p>
                <strong>Detalles:</strong>
                <span data-summary="detalles">Sin especificaciones</span>
            </p>

            <p style="
                margin: 15px 0 0;
                color: #b69a78;
                font-size: 12px;
            ">
                Este resumen es una vista previa de tu solicitud.
                Las medidas se expresan en centímetros.
            </p>

        `;

        formulario.appendChild(resumen);

    }


    /* =====================================================
       ACTUALIZAR RESUMEN
    ===================================================== */

    function actualizarResumen(campos) {

        const resumen = document.getElementById(
            "salomeConfigSummary"
        );

        if (!resumen) return;

        const tipo = campos.tipo.value || "Pendiente";

        const madera = campos.madera.value || "Pendiente";

        const ancho = campos.ancho.value;

        const profundidad = campos.profundidad.value;

        const alto = campos.alto.value;

        const detalles = campos.detalles
            ? campos.detalles.value.trim()
            : "";

        const dimensiones = ancho && profundidad && alto
            ? `${ancho} cm × ${profundidad} cm × ${alto} cm`
            : "Pendientes";

        establecerTexto(resumen, "tipo", tipo);

        establecerTexto(resumen, "madera", madera);

        establecerTexto(resumen, "dimensiones", dimensiones);

        establecerTexto(
            resumen,
            "detalles",
            detalles || "Sin especificaciones"
        );

    }


    /* =====================================================
       INSERTAR TEXTO DE FORMA SEGURA
    ===================================================== */

    function establecerTexto(contenedor, campo, valor) {

        const elemento = contenedor.querySelector(
            `[data-summary="${campo}"]`
        );

        if (!elemento) return;

        elemento.textContent = valor;

    }

})();