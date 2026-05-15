# 🛡️ DataStore Secure-Link para Roblox

**DataStore Secure-Link** es un wrapper robusto y seguro para `DataStoreService` en Roblox. [cite_start]Está diseñado para mitigar exploits comunes, evitar el throttling (saturación) de peticiones y garantizar la integridad de los datos de tus jugadores mediante firmas digitales y sanitización automática[cite: 98, 101].

## 🚀 Problemas que resuelve

| Problema | Solución con Secure-Link |
| :--- | :--- |
| **Exploits de datos** | [cite_start]Bloquea incrementos de valores imposibles (ej. subir 100 niveles de golpe)[cite: 101]. |
| **Manipulación externa** | [cite_start]Cada registro lleva una firma digital única para detectar ediciones fuera del juego[cite: 101, 118]. |
| **Uso desde el cliente** | [cite_start]Protección nativa que impide que el código corra en un `LocalScript`[cite: 101, 106]. |
| **Spam / Throttling** | [cite_start]Implementa un cooldown obligatorio de 6 segundos y caché en memoria[cite: 101, 109]. |

## 🛡️ Las 4 Capas de Protección

1.  [cite_start]**Server Guard:** El módulo lanza un error inmediato si detecta que un cliente intenta ejecutarlo[cite: 106].
2.  [cite_start]**Cooldown & Cache:** Evita errores de escritura excesiva y mejora el rendimiento leyendo desde memoria cuando es posible[cite: 110].
3.  **Sanitización Dinámica:** Compara los datos nuevos con el inicio de sesión del jugador. [cite_start]Si el delta supera el límite (ej. +5 niveles), el guardado se cancela[cite: 113, 114].
4.  [cite_start]**Firma de Metadatos:** Genera un hash único (HMAC-style) usando una clave secreta y los datos guardados para asegurar que no han sido alterados[cite: 117, 118].

## 📦 Instalación

1.  [cite_start]**Habilitar API:** En Roblox Studio, ve a `Game Settings > Security` y activa **Enable Studio Access to API Services**[cite: 152].
2.  [cite_start]**Importar Módulo:** Crea un `ModuleScript` llamado `DataStore_SecureLink` dentro de **ServerScriptService**[cite: 157, 159].
    * [cite_start]*Importante: Nunca lo coloques en ReplicatedStorage para proteger tu clave secreta*[cite: 159].
3.  [cite_start]**Configurar:** Abre el módulo y cambia la `SECRET_KEY` por una cadena larga y única[cite: 163, 165].

## 💻 Ejemplo de Uso Rápido

```lua
local SecureLink = require(game.ServerScriptService.DataStore_SecureLink)
local PlayerStore = SecureLink.getStore("PlayerData")

-- Cargar datos (con verificación de integridad automática)
game.Players.PlayerAdded:Connect(function(player)
    local data, err = PlayerStore:Get(tostring(player.UserId))
    if not err then
        print("Datos cargados: ", data)
    end
end)

-- Guardar datos (con sanitización y firma)
game.Players.PlayerRemoving:Connect(function(player)
    local dataToSave = { Level = 5, Coins = 500 }
    local ok, err = PlayerStore:Set(tostring(player.UserId), dataToSave)
    
    -- Limpieza de caché para liberar memoria
    SecureLink.cleanup("PlayerData", tostring(player.UserId))
end)