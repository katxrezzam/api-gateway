# Diagramas de secuencia — api-gateway

Requerimiento no funcional (Parte I/III): *"Elaborar diagramas de secuencia de cada
microservicio."*

`api-gateway` no tiene lógica de negocio propia (Spring Cloud Gateway enruta por prefijo de path
+ `lb://` vía Eureka); el único flujo propio es la validación de JWT antes de rutear.

## Validación de JWT + ruteo

Rutas públicas exactas: `/auth/register`, `/auth/login`. Prefijos públicos: `/customers`,
`/wallets` (clientes se dan de alta antes de tener credenciales; un monedero Yanki no exige ser
cliente del banco). Todo lo demás exige `Authorization: Bearer <token>` válido.

```mermaid
sequenceDiagram
    actor Cliente
    participant GW as api-gateway
    participant Eureka as eureka-server
    participant Servicio as microservicio destino

    Cliente->>GW: request a cualquier path
    GW->>GW: JwtAuthenticationFilter - ¿path público?
    alt ruta pública (/auth/register, /auth/login, /customers/**, /wallets/**)
        GW->>Eureka: lb://servicio-destino (resuelve instancia)
        Eureka-->>GW: instancia
        GW->>Servicio: forward sin exigir token
        Servicio-->>GW: respuesta
    else ruta protegida
        alt sin header Authorization o token inválido/expirado
            GW-->>Cliente: 401 Unauthorized (no llega al servicio)
        else token válido
            GW->>GW: extrae claims (customerId, role) del JWT
            GW->>Eureka: lb://servicio-destino
            Eureka-->>GW: instancia
            GW->>Servicio: forward
            Servicio-->>GW: respuesta
        end
    end
    GW-->>Cliente: respuesta
```
