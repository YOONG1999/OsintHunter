# Integraciones OSINT externas

OsintHunter integra los motores externos mediante sus APIs oficiales. Los servicios auxiliares deben desplegarse en una red privada; no publiques sus paneles ni APIs sin autenticación y TLS.

## Variables de entorno en OsintHunter

- `CENSYS_API_ID` y `CENSYS_API_SECRET`: habilitan Censys desde Ajustes/API.
- `THEHARVESTER_URL`: URL base privada de HarvestView, sin barra final. Ejemplo: `http://theharvester.internal:5000`.
- `THEHARVESTER_API_KEY`: misma clave configurada como `THEHARVESTER_API_KEY` en el servicio theHarvester.
- `SPIDERFOOT_URL`: URL base privada de SpiderFoot, sin barra final. Ejemplo: `http://spiderfoot.internal:5001`.

No guardes claves en Git ni en el frontend. Configúralas como variables secretas del servicio.

## theHarvester

Desplegá la versión oficial de theHarvester/HarvestView como servicio privado. Configurá `THEHARVESTER_API_KEY` en ese servicio y habilitá la API REST documentada. OsintHunter crea ejecuciones finitas con fuentes pasivas `crtsh`, `certspotter` y `commoncrawl`, consulta su estado y normaliza hallazgos en el caso. La versión actual oficial requiere Python 3.14 y recomienda su instalación con `uv` o Docker; no se instala dentro del runtime principal de OsintHunter.

## SpiderFoot

Desplegá SpiderFoot como servicio privado accesible solo desde OsintHunter. El conector limita el módulo solicitado a `sfp_crt`, `sfp_whois` y `sfp_dnsresolve`; no solicita escaneo de puertos ni módulos de fuerza bruta. La API comunitaria de SpiderFoot no ofrece autenticación propia uniforme en todas las versiones: mantené el servicio en red privada y no lo expongas a Internet.

## Censys y Shodan

Censys se consulta mediante Hosts Search API v2 usando API ID/Secret. Shodan continúa utilizando el módulo existente y `SHODAN_API_KEY`. Los resultados se limitan a infraestructura pública y observaciones de fuentes externas.

## FOCA y Metagoofil

El módulo nativo `doc_metadata` ya realiza la función de descubrimiento y extracción de metadatos inspirada en ambas herramientas: documentos públicos indexados, descarga limitada y extracción de autor, software y metadatos OOXML/PDF/OLE. No se ejecuta el cliente FOCA de Windows (requiere .NET Framework y SQL Server); no se copia ni se distribuye su binario.

## Maltego

Exportá el grafo del caso desde **Exportar → Maltego / GraphML**. Es un intercambio GraphML compatible con flujos de importación de grafos; no es una integración con el servidor ni con transforms comerciales de Maltego.

## Verificación operativa

Después de configurar los servicios privados y las claves:
1. Confirmá que las URLs internas responden desde OsintHunter.
2. Ejecutá un análisis de un dominio propio o autorizado.
3. Revisá los estados y fuentes de cada módulo; los resultados sin evidencia no se inventan.

## WhatsApp · superficie pública

El módulo nativo `whatsapp_public_intel` combina el análisis E.164 de `libphonenumber` con consultas web reproducibles para menciones públicas, enlaces `wa.me`, referencias empresariales y reportes públicos de spam. También genera un enlace oficial Click to Chat y devuelve zona de numeración aproximada, operador original y zonas horarias cuando están disponibles. No hay un número precargado: el objetivo se escribe manualmente en cada búsqueda.

La salida distingue explícitamente entre metadatos del plan de numeración y datos de una cuenta. No confirma si el número está registrado en WhatsApp, no consulta fotos/estados/última conexión/dispositivos/configuración privada y no estima la ubicación actual del dispositivo.

### Proyectos revisados

- `kinghacker0/WhatsApp-OSINT`: sus seis endpoints dependen de una API RapidAPI. Se incorporó un conector para los seis endpoints RapidAPI (foto, about, Business, dispositivos, consulta completa y privacidad). Requiere configurar `whatsapp_rapidapi` en Ajustes/API. El número se introduce manualmente como objetivo y no se guarda como valor predeterminado. La disponibilidad, parámetros y respuestas dependen del proveedor y deben validarse con una clave activa.
- `Mangesh-Bhattacharya/WhatsApp-OSINT`: se toma como referencia su modo Zero-Auth para metadatos telefónicos y generación de búsquedas públicas. No se copian sus archivos ni su geolocalización estática por prefijos; se incluye un ejecutable local basado en Neonize; la sesión se vincula por QR y queda en el PC. No requiere número preconfigurado: el identificador se obtiene de la sesión vinculada. La compatibilidad de métodos debe probarse localmente.

RapidAPI se configura con `whatsapp_rapidapi` en Ajustes/API (variable `RAPIDAPI_KEY` como alternativa). Para el modo local, instalá `requirements-local-whatsapp.txt` y ejecutá `python tools/whatsapp_selfhosted.py`; Neonize no se instala en Render. La sesión se guarda en `data/whatsapp/owner_session.db` y el informe en `data/whatsapp/self_audit.json`. No subas esos archivos a GitHub ni los envíes a Render. Los resultados de buscadores son enlaces de consulta, no hallazgos confirmados.
