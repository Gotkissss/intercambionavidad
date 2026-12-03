# Intercambio navideño

Página para el intercambio de regalos: cada quien elige su nombre, escribe su código secreto y saca su papelito.

## Cómo funciona

- El organizador entra en `https://<tu-dominio>/#organizar` con la contraseña de `ADMIN_PASSWORD`.
- Agrega a los participantes y, si quiere, elige a mano quién le regala a quién. El resto se sortea al azar.
- Cada resultado se guarda cifrado con el código de esa persona (AES-GCM, clave derivada con PBKDF2).
  El servidor y el organizador no ven los resultados al azar. Solo los ve quien tiene el código.
- La parte pública no guarda nada que muestre qué parejas se eligieron a mano.

## Servidor

`server.js` usa solo Node (sin dependencias). Guarda los datos en `store.json` dentro de
`RAILWAY_VOLUME_MOUNT_PATH` (o `DATA_DIR`, o `./data` en local).

| Variable | Para qué |
| --- | --- |
| `ADMIN_PASSWORD` | Contraseña del organizador. Sin ella nadie entra al panel. |
| `PORT` | Puerto (Railway lo pone solo). |

En local:

```sh
ADMIN_PASSWORD=algo-largo node server.js
```
