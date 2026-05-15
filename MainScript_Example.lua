-- ============================================================
--  EJEMPLO DE USO  |  Script principal (ServerScript)
--  Coloca este Script en: ServerScriptService
-- ============================================================

-- 1) Requerir el módulo (colócalo en ReplicatedStorage o ServerScriptService)
local SecureLink = require(game.ServerScriptService.DataStore_SecureLink)

-- 2) Obtener una referencia al DataStore de jugadores
local PlayerStore = SecureLink.getStore("PlayerData")

-- ─────────────────────────────────────────────────────────────
-- Función: Cargar datos cuando un jugador se une
-- ─────────────────────────────────────────────────────────────
local function onPlayerAdded(player)
	local key = tostring(player.UserId)

	-- Leer datos del jugador
	local data, err = PlayerStore:Get(key)

	if err then
		warn("No se pudieron cargar los datos de " .. player.Name .. ": " .. err)
		return
	end

	if data == nil then
		-- Jugador nuevo: crear datos por defecto
		data = {
			Level  = 1,
			Coins  = 0,
			Exp    = 0,
			Health = 100,
		}
		print("Nuevo jugador detectado. Creando perfil para: " .. player.Name)
	else
		print("Datos cargados para " .. player.Name .. " | Nivel: " .. tostring(data.Level))
	end

	-- Guardar en leaderstats (opcional)
	local leaderstats = Instance.new("Folder")
	leaderstats.Name = "leaderstats"
	leaderstats.Parent = player

	local levelStat = Instance.new("IntValue")
	levelStat.Name  = "Level"
	levelStat.Value = data.Level or 1
	levelStat.Parent = leaderstats
end

-- ─────────────────────────────────────────────────────────────
-- Función: Guardar datos cuando el jugador se va
-- ─────────────────────────────────────────────────────────────
local function onPlayerRemoving(player)
	local key = tostring(player.UserId)

	-- Construir datos actualizados desde leaderstats
	local leaderstats = player:FindFirstChild("leaderstats")
	if not leaderstats then return end

	local dataToSave = {
		Level  = leaderstats.Level.Value,
		Coins  = 250,   -- En producción, obtén esto de tu sistema de monedas
		Exp    = 1200,  -- Igual, usa el valor real del jugador
		Health = 100,
	}

	-- Intentar guardar con SecureLink (incluye sanitización + firma)
	local success, err = PlayerStore:Set(key, dataToSave)

	if success then
		print("Datos guardados correctamente para: " .. player.Name)
	else
		warn("Error al guardar datos de " .. player.Name .. ": " .. tostring(err))
	end

	-- Liberar memoria del caché para este jugador
	SecureLink.cleanup("PlayerData", key)
end

-- ─────────────────────────────────────────────────────────────
-- Función: Actualización atómica (uso de Update)
-- ─────────────────────────────────────────────────────────────
local function addCoins(player, amount)
	local key = tostring(player.UserId)

	local success, err = PlayerStore:Update(key, function(oldData)
		if oldData == nil then
			return { Level = 1, Coins = amount, Exp = 0, Health = 100 }
		end
		oldData.Coins = (oldData.Coins or 0) + amount
		return oldData
	end)

	if not success then
		warn("No se pudieron agregar monedas: " .. tostring(err))
	end
end

-- ─────────────────────────────────────────────────────────────
-- Conexión de eventos
-- ─────────────────────────────────────────────────────────────
game.Players.PlayerAdded:Connect(onPlayerAdded)
game.Players.PlayerRemoving:Connect(onPlayerRemoving)

-- Manejar jugadores ya conectados (al recargar el script en Studio)
for _, player in ipairs(game.Players:GetPlayers()) do
	task.spawn(onPlayerAdded, player)
end

-- Ejemplo de uso de addCoins después de 5 segundos (solo para prueba)
task.delay(5, function()
	for _, player in ipairs(game.Players:GetPlayers()) do
		addCoins(player, 100)
		print("Se agregaron 100 monedas a " .. player.Name)
	end
end)
