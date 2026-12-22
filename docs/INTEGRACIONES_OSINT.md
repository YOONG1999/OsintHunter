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

## WhatsApp · consulta por número

El módulo `whatsapp_selfhosted` es el modo **Self-hosted Zero-Auth**: se ejecuta dentro de OsintHunter y toma el teléfono que el usuario escribe manualmente en la búsqueda general. No requiere QR, sesión de WhatsApp, vincular dispositivos ni guardar un número predeterminado. Usa `libphonenumber` para validar y normalizar E.164, obtener país/región del plan de numeración, tipo de línea, operador original y zonas horarias; consulta la página pública Click to Chat y genera enlaces de búsqueda web.

La señal HTTP de Click to Chat es deliberadamente conservadora: si la página expone metadatos públicos, se registran como señal pública; si no, el resultado es inconcluso. No confirma registro, titularidad ni actividad de la cuenta. El área del prefijo no es GPS ni ubicación actual. No obtiene fotos, About, dispositivos vinculados ni ajustes privados sin una sesión autorizada.

### RapidAPI opcional

El módulo `whatsapp_rapidapi` es una integración separada que consulta los seis endpoints declarados por el proveedor `whatsapp-osint.p.rapidapi.com`: foto, About, Business, dispositivos, consulta completa y privacidad. Requiere configurar `whatsapp_rapidapi` en Ajustes/API (variable `RAPIDAPI_KEY`). El número se introduce manualmente en cada búsqueda. La disponibilidad, parámetros, permisos y respuestas dependen del proveedor; cada endpoint informa sus errores por separado. Una respuesta HTTP 200 no garantiza que contenga el dato solicitado.

### Referencias de implementación

- `kinghacker0/WhatsApp-OSINT`: referencia de los seis endpoints RapidAPI; no se debe presentar como self-hosted ni como Zero-Auth.
- `Mangesh-Bhattacharya/WhatsApp-OSINT`: referencia del motor Zero-Auth por número. Su modo de sesión vinculada es distinto y no se incorpora aquí.

No se usa Neonize ni se almacena una sesión local. No existe un número precargado ni una variable de entorno con el número objetivo. Los datos privados no se inventan ni se sustituyen por señales indirectas.
