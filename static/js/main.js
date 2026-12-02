document.addEventListener("DOMContentLoaded", () => {

    // AÑO AUTOMÁTICO
    const year = document.getElementById("currentYear");

    if (year) {
        year.textContent = new Date().getFullYear();
    }

    // ENCABEZADO AL DESPLAZARSE
    const header = document.getElementById("siteHeader");

    const updateHeader = () => {
        if (header) {
            header.classList.toggle("scrolled", window.scrollY > 30);
        }
    };

    window.addEventListener("scroll", updateHeader, {
        passive: true
    });

    updateHeader();

    // MENÚ MÓVIL
    const toggle = document.getElementById("menuToggle");
    const nav = document.getElementById("mainNav");

    if (toggle && nav) {

        toggle.addEventListener("click", () => {
            const isOpen = nav.classList.toggle("open");

            toggle.setAttribute("aria-expanded", String(isOpen));
            toggle.setAttribute(
                "aria-label",
                isOpen ? "Cerrar menú" : "Abrir menú"
            );
        });

        nav.querySelectorAll("a").forEach(link => {
            link.addEventListener("click", () => {
                nav.classList.remove("open");
                toggle.setAttribute("aria-expanded", "false");
                toggle.setAttribute("aria-label", "Abrir menú");
            });
        });
    }

    // ANIMACIONES AL APARECER EN PANTALLA
    const elements = document.querySelectorAll(".reveal");

    const reduceMotion = window.matchMedia(
        "(prefers-reduced-motion: reduce)"
    ).matches;

    if (reduceMotion) {

        elements.forEach(element => {
            element.classList.add("visible");
        });

    } else if ("IntersectionObserver" in window) {

        const observer = new IntersectionObserver(entries => {

            entries.forEach(entry => {

                if (entry.isIntersecting) {
                    entry.target.classList.add("visible");
                    observer.unobserve(entry.target);
                }

            });

        }, {
            threshold: 0.12
        });

        elements.forEach(element => observer.observe(element));

    } else {

        elements.forEach(element => {
            element.classList.add("visible");
        });

    }

});


// PERSONALIZACIÓN DE APARIENCIA - FUNCIÓN INDEPENDIENTE
document.addEventListener("DOMContentLoaded", () => {

    const menu = document.getElementById("appearanceMenu");

    const options = document.querySelectorAll(
        "[data-salome-theme-choice]"
    );

    if (!menu || !options.length) return;

    const storageKey = "salome_muebles_tema";

    const allowedThemes = [
        "original",
        "claro",
        "oscuro",
        "contraste"
    ];

    const applyTheme = (theme) => {

        const selectedTheme = allowedThemes.includes(theme)
            ? theme
            : "original";

        if (selectedTheme === "original") {

            document.body.removeAttribute("data-salome-theme");

        } else {

            document.body.setAttribute(
                "data-salome-theme",
                selectedTheme
            );

        }

        options.forEach(option => {

            option.setAttribute(
                "aria-pressed",
                String(
                    option.dataset.salomeThemeChoice === selectedTheme
                )
            );

        });

        try {

            localStorage.setItem(storageKey, selectedTheme);

        } catch (error) {

            // La apariencia sigue funcionando aunque el navegador
            // bloquee el almacenamiento.

        }

    };

    let savedTheme = "original";

    try {

        savedTheme = localStorage.getItem(storageKey) || "original";

    } catch (error) {

        // Se conserva el tema original si el almacenamiento no está disponible.

    }

    applyTheme(savedTheme);

    options.forEach(option => {

        option.addEventListener("click", () => {

            applyTheme(option.dataset.salomeThemeChoice);

            menu.removeAttribute("open");

        });

    });

    document.addEventListener("click", event => {

        if (!menu.contains(event.target)) {
            menu.removeAttribute("open");
        }

    });

    document.addEventListener("keydown", event => {

        if (event.key === "Escape") {
            menu.removeAttribute("open");
        }

    });

});


// MEJORAS ADICIONALES DE ACCESIBILIDAD Y USABILIDAD
// EXCLUSIVAMENTE PARA LA TIENDA PÚBLICA
document.addEventListener("DOMContentLoaded", () => {

    // =====================================================
    // 1. PREFERENCIAS DE TAMAÑO DE TEXTO
    // =====================================================

    const textSizeButtons = document.querySelectorAll(
        "[data-salome-text-size]"
    );

    const textStorageKey = "salome_muebles_tamano_texto";

    const allowedTextSizes = [
        "normal",
        "grande",
        "muy-grande"
    ];

    const applyTextSize = (size) => {

        const selectedSize = allowedTextSizes.includes(size)
            ? size
            : "normal";

        if (selectedSize === "normal") {

            document.body.removeAttribute(
                "data-salome-text-size"
            );

        } else {

            document.body.setAttribute(
                "data-salome-text-size",
                selectedSize
            );

        }

        textSizeButtons.forEach(button => {

            button.setAttribute(
                "aria-pressed",
                String(
                    button.dataset.salomeTextSize === selectedSize
                )
            );

        });

        try {

            localStorage.setItem(
                textStorageKey,
                selectedSize
            );

        } catch (error) {

            // El control sigue funcionando aunque localStorage
            // no esté disponible.

        }

    };

    let savedTextSize = "normal";

    try {

        savedTextSize = localStorage.getItem(textStorageKey) || "normal";

    } catch (error) {

        // Se mantiene el tamaño normal si el almacenamiento está bloqueado.

    }

    applyTextSize(savedTextSize);

    textSizeButtons.forEach(button => {

        button.addEventListener("click", () => {

            applyTextSize(button.dataset.salomeTextSize);

        });

    });


    // =====================================================
    // 2. IDENTIFICAR LA PÁGINA ACTUAL
    // =====================================================

    const currentPath = window.location.pathname.replace(/\/$/, "") || "/";
    const currentHash = window.location.hash;

    const navigationLinks = Array.from(
        document.querySelectorAll("#mainNav a")
    );

    let currentPageMarked = false;

    navigationLinks.forEach(link => {

        const linkUrl = new URL(
            link.href,
            window.location.origin
        );

        const linkPath = linkUrl.pathname.replace(/\/$/, "") || "/";

        const isCurrentPage = (
            linkPath === currentPath &&
            !linkUrl.hash
        );

        const isCurrentSection = (
            Boolean(linkUrl.hash) &&
            Boolean(currentHash) &&
            linkUrl.hash === currentHash
        );

        if (isCurrentSection) {

            link.setAttribute("aria-current", "location");

        } else if (isCurrentPage && !currentPageMarked) {

            link.setAttribute("aria-current", "page");

            currentPageMarked = true;

        } else {

            link.removeAttribute("aria-current");

        }

    });


    // =====================================================
    // 3. MEJORAR LA IDENTIFICACIÓN DE CAMPOS OBLIGATORIOS
    // =====================================================

    document.querySelectorAll("form").forEach(form => {

        form.querySelectorAll(
            "input[required], select[required], textarea[required]"
        ).forEach(field => {

            field.setAttribute("aria-required", "true");

            field.addEventListener("invalid", () => {

                field.setAttribute("aria-invalid", "true");

            });

            field.addEventListener("input", () => {

                if (field.checkValidity()) {
                    field.removeAttribute("aria-invalid");
                }

            });

            field.addEventListener("change", () => {

                if (field.checkValidity()) {
                    field.removeAttribute("aria-invalid");
                }

            });

            const fieldId = field.id;

            if (!fieldId) return;

            const label = Array.from(
                form.querySelectorAll("label[for]")
            ).find(item => item.htmlFor === fieldId);

            if (
                label &&
                !label.querySelector(".salome-required-mark")
            ) {

                const mark = document.createElement("span");

                mark.className = "salome-required-mark";
                mark.textContent = "*";

                mark.setAttribute("aria-hidden", "true");

                label.appendChild(mark);

            }

        });

    });


    // =====================================================
    // 4. BOTÓN PARA VOLVER A LA PÁGINA ANTERIOR
    // =====================================================

    const backButton = document.getElementById(
        "salomeBackButton"
    );

    if (backButton) {

        backButton.addEventListener("click", () => {

            if (window.history.length > 1) {

                window.history.back();

            } else {

                window.location.href = "/";

            }

        });

    }


    // =====================================================
    // 5. CERRAR AYUDA RÁPIDA CON ESCAPE
    // =====================================================

    const helpWidget = document.getElementById(
        "salomeHelpWidget"
    );

    document.addEventListener("keydown", event => {

        if (event.key === "Escape" && helpWidget) {
            helpWidget.removeAttribute("open");
        }

    });

});


// =========================================================
// 6. ACCESIBILIDAD PARA LECTORES DE PANTALLA
// =========================================================

document.addEventListener("DOMContentLoaded", () => {

    // Identificar las regiones principales de la tienda.

    const mainContent = document.getElementById("mainContent");

    if (mainContent) {

        mainContent.setAttribute(
            "aria-label",
            "Contenido principal de Salomé Muebles"
        );

    }

    const header = document.getElementById("siteHeader");

    if (header) {

        header.setAttribute(
            "role",
            "banner"
        );

    }

    const footer = document.querySelector(".site-footer");

    if (footer) {

        footer.setAttribute(
            "role",
            "contentinfo"
        );

    }

    const navigation = document.getElementById("mainNav");

    if (navigation) {

        navigation.setAttribute(
            "aria-label",
            "Menú principal de navegación"
        );

    }

    // Los iconos decorativos no deben ser anunciados
    // como contenido independiente.

    document.querySelectorAll(
        ".icon-button svg, .account-trigger svg, .brand svg"
    ).forEach(icon => {

        icon.setAttribute("aria-hidden", "true");
        icon.setAttribute("focusable", "false");

    });

    // Crear una región para comunicar mensajes al lector
    // de pantalla cuando la aplicación lo necesite.

    if (!document.getElementById("salomeLiveRegion")) {

        const liveRegion = document.createElement("div");

        liveRegion.id = "salomeLiveRegion";
        liveRegion.className = "salome-sr-only";

        liveRegion.setAttribute("role", "status");
        liveRegion.setAttribute("aria-live", "polite");
        liveRegion.setAttribute("aria-atomic", "true");

        document.body.appendChild(liveRegion);

    }

});


// =========================================================
// 7. ATAJOS DE TECLADO PARA LA TIENDA PÚBLICA
// =========================================================

document.addEventListener("DOMContentLoaded", () => {

    const helpWidget = document.getElementById(
        "salomeHelpWidget"
    );

    const announce = (message) => {

        const liveRegion = document.getElementById(
            "salomeLiveRegion"
        );

        if (!liveRegion) return;

        liveRegion.textContent = "";

        window.setTimeout(() => {
            liveRegion.textContent = message;
        }, 40);

    };

    const isWritingField = (element) => {

        if (!element) return false;

        const tagName = element.tagName
            ? element.tagName.toLowerCase()
            : "";

        return (
            tagName === "input" ||
            tagName === "textarea" ||
            tagName === "select" ||
            element.isContentEditable
        );

    };

    document.addEventListener("keydown", event => {

        // No ejecutar atajos mientras el usuario escribe.
        if (isWritingField(event.target)) return;

        // Evitar interferir con combinaciones del navegador
        // o del sistema operativo.
        if (
            event.ctrlKey ||
            event.metaKey ||
            event.shiftKey
        ) {
            return;
        }

        if (!event.altKey) return;

        const key = event.key.toLowerCase();

        // ALT + 1: ir al inicio.
        if (key === "1") {

            event.preventDefault();

            window.location.href = "/";

            return;

        }

        // ALT + 2: ir al catálogo.
        if (key === "2") {

            event.preventDefault();

            const catalogLink = document.querySelector(
                '#mainNav a[href*="catalogo"]'
            );

            if (catalogLink) {

                catalogLink.click();

            } else {

                announce("No se encontró el acceso al catálogo.");

            }

            return;

        }

        // ALT + 3: ir al carrito.
        if (key === "3") {

            event.preventDefault();

            const cartLink = document.querySelector(
                ".cart-link"
            );

            if (cartLink) {

                window.location.href = cartLink.href;

            }

            return;

        }

        // ALT + 0: abrir o cerrar la ayuda.
        if (key === "0") {

            event.preventDefault();

            if (helpWidget) {

                const isOpen = helpWidget.hasAttribute("open");

                if (isOpen) {

                    helpWidget.removeAttribute("open");

                    announce("Ayuda cerrada.");

                } else {

                    helpWidget.setAttribute("open", "");

                    const trigger = helpWidget.querySelector("summary");

                    if (trigger) {
                        trigger.focus();
                    }

                    announce("Ayuda rápida abierta.");

                }

            }

        }

    });

});


// =========================================================
// 8. MEJORAS DE NAVEGACIÓN CON TECLADO
// =========================================================

document.addEventListener("DOMContentLoaded", () => {

    const toggle = document.getElementById("menuToggle");
    const navigation = document.getElementById("mainNav");

    if (toggle && navigation) {

        // Al abrir el menú, el foco puede pasar al primer enlace.
        toggle.addEventListener("keydown", event => {

            if (
                event.key === "ArrowDown" &&
                navigation.classList.contains("open")
            ) {

                const firstLink = navigation.querySelector("a");

                if (firstLink) {

                    event.preventDefault();
                    firstLink.focus();

                }

            }

        });

        // Cerrar el menú si se cambia el tamaño de pantalla
        // y se pasa al diseño de escritorio.

        window.addEventListener("resize", () => {

            if (window.innerWidth > 760) {

                navigation.classList.remove("open");

                toggle.setAttribute(
                    "aria-expanded",
                    "false"
                );

                toggle.setAttribute(
                    "aria-label",
                    "Abrir menú"
                );

            }

        });

        // Escape cierra el menú y devuelve el foco al botón.

        document.addEventListener("keydown", event => {

            if (
                event.key === "Escape" &&
                navigation.classList.contains("open")
            ) {

                navigation.classList.remove("open");

                toggle.setAttribute(
                    "aria-expanded",
                    "false"
                );

                toggle.setAttribute(
                    "aria-label",
                    "Abrir menú"
                );

                toggle.focus();

            }

        });

    }

});


// =========================================================
// 9. INDICAR EL ESTADO DEL MENÚ DE CUENTA Y APARIENCIA
// =========================================================

document.addEventListener("DOMContentLoaded", () => {

    const accessibleMenus = [
        "accountMenu",
        "appearanceMenu",
        "salomeHelpWidget"
    ];

    accessibleMenus.forEach(menuId => {

        const menu = document.getElementById(menuId);

        if (!menu) return;

        const summary = menu.querySelector("summary");

        if (!summary) return;

        const updateState = () => {

            summary.setAttribute(
                "aria-expanded",
                String(menu.hasAttribute("open"))
            );

        };

        updateState();

        menu.addEventListener("toggle", updateState);

    });

});


// =========================================================
// 10. FOCO VISIBLE Y NAVEGACIÓN DEL CONTENIDO PRINCIPAL
// =========================================================

document.addEventListener("DOMContentLoaded", () => {

    const skipLink = document.querySelector(
        ".salome-skip-link, .skip-link"
    );

    const mainContent = document.getElementById(
        "mainContent"
    );

    if (skipLink && mainContent) {

        skipLink.addEventListener("click", event => {

            event.preventDefault();

            mainContent.setAttribute("tabindex", "-1");

            mainContent.focus();

            mainContent.scrollIntoView({
                behavior: window.matchMedia(
                    "(prefers-reduced-motion: reduce)"
                ).matches ? "auto" : "smooth",
                block: "start"
            });

        });

    }

});


// =========================================================
// 11. MEJORA DE IMÁGENES PARA TECNOLOGÍAS DE ASISTENCIA
// =========================================================

document.addEventListener("DOMContentLoaded", () => {

    // No se inventan descripciones para imágenes sin texto alternativo.
    // Se identifican para facilitar su revisión posterior.

    document.querySelectorAll("img").forEach(image => {

        if (!image.hasAttribute("alt")) {

            image.dataset.salomeAltPendiente = "true";

        }

    });

});


// =========================================================
// 12. PREVENIR QUE LOS BOTONES SIN TIPO CAMBIEN
//     ACCIDENTALMENTE EL COMPORTAMIENTO DE FORMULARIOS
// =========================================================

document.addEventListener("DOMContentLoaded", () => {

    document.querySelectorAll("button:not([type])").forEach(button => {

        if (!button.closest("form")) {

            button.setAttribute("type", "button");

        }

    });

});