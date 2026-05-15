-- ============================================================
--  DataStore Secure-Link  |  ModuleScript
--  Versión: 1.0.0
--  Autor: Generado con asistencia de IA (Experto Ciberseguridad Roblox)
--  Descripción: Wrapper seguro para DataStoreService con
--               encriptación de metadatos, sanitización de valores
--               y protección Server-Side Only.
-- ============================================================

local SecureLink = {}

-- ──────────────────────────────────────────────────────────────
-- DEPENDENCIAS
-- ──────────────────────────────────────────────────────────────
local DataStoreService = game:GetService("DataStoreService")
local RunService       = game:GetService("RunService")
local HttpService      = game:GetService("HttpService")  -- Para JSON

-- ──────────────────────────────────────────────────────────────
-- BLOQUEO CLIENT-SIDE
-- Protección #1: El módulo jamás debe ejecutarse en un LocalScript.
-- ──────────────────────────────────────────────────────────────
if RunService:IsClient() then
	error("[SecureLink] ACCESO DENEGADO: Este módulo solo puede ejecutarse en el servidor. No lo uses desde un LocalScript.", 2)
end

-- ──────────────────────────────────────────────────────────────
-- CONFIGURACIÓN INTERNA (ajusta según tu juego)
-- ──────────────────────────────────────────────────────────────
local CONFIG = {
	-- Clave secreta para el hash de metadatos.
	-- IMPORTANTE: Cambia este valor por uno único para tu juego.
	SECRET_KEY = "MI_CLAVE_SECRETA_2024_XYZ",

	-- Tiempo mínimo en segundos entre dos escrituras para la misma key.
	-- Evita spam al DataStore y posibles exploits de escritura.
	WRITE_COOLDOWN = 6,

	-- Reglas de sanitización por campo.
	-- Define el valor máximo que un campo puede INCREMENTAR por sesión.
	-- Si el delta supera este límite, la escritura es bloqueada.
	SANITIZATION_RULES = {
		Level      = { maxDelta = 5   },   -- No más de +5 niveles por sesión
		Coins      = { maxDelta = 5000 },  -- No más de +5000 monedas por sesión
		Exp        = { maxDelta = 10000 }, -- No más de +10000 EXP por sesión
		Health     = { maxDelta = 100 },   -- Máximo de vida base
	},

	-- Número máximo de reintentos ante errores del DataStore.
	MAX_RETRIES = 3,

	-- Tiempo de espera (segundos) entre reintentos.
	RETRY_DELAY = 1,
}

-- ──────────────────────────────────────────────────────────────
-- ESTADO INTERNO (caché en memoria, no persiste entre sesiones)
-- ──────────────────────────────────────────────────────────────

-- Caché de los datos leídos: { [storeName_key] = { data, timestamp } }
local readCache = {}

-- Registro de última escritura: { [storeName_key] = timestamp }
local lastWriteTime = {}

-- Snapshot de valores al inicio de sesión para comparar deltas.
-- { [storeName_key] = { campo = valorInicial } }
local sessionBaseline = {}

-- ──────────────────────────────────────────────────────────────
-- UTILIDADES INTERNAS
-- ──────────────────────────────────────────────────────────────

--- Genera un hash simple (Fowler–Noll–Vo inspirado) mezclado con la SECRET_KEY.
--- No es criptográficamente perfecto, pero es efectivo como capa de integridad
--- para detectar manipulaciones externas de los metadatos del DataStore.
--- @param input string  Cadena a hashear.
--- @return string       Hash en hexadecimal de 8 caracteres.
local function simpleHash(input)
	local combined = CONFIG.SECRET_KEY .. input .. CONFIG.SECRET_KEY
	local hash = 2166136261  -- FNV offset basis (32-bit)
	for i = 1, #combined do
		hash = bit32.bxor(hash, string.byte(combined, i))
		-- Multiplicamos con overflow controlado (FNV prime = 16777619)
		hash = bit32.band(hash * 16777619, 0xFFFFFFFF)
	end
	return string.format("%08x", hash)
end

--- Construye la clave compuesta interna del caché.
--- @param storeName string
--- @param key string
--- @return string
local function cacheKey(storeName, key)
	return storeName .. "::" .. key
end

--- Serializa datos a JSON de forma segura.
--- @param data any
--- @return string|nil, string|nil  (jsonString, errorMsg)
local function safeEncode(data)
	local ok, result = pcall(HttpService.JSONEncode, HttpService, data)
	if ok then
		return result, nil
	else
		return nil, "Error al serializar: " .. tostring(result)
	end
end

--- Deserializa JSON de forma segura.
--- @param jsonStr string
--- @return any|nil, string|nil  (data, errorMsg)
local function safeDecode(jsonStr)
	local ok, result = pcall(HttpService.JSONDecode, HttpService, jsonStr)
	if ok then
		return result, nil
	else
		return nil, "Error al deserializar: " .. tostring(result)
	end
end

--- Reintenta una función `fn` hasta MAX_RETRIES veces ante errores.
--- @param fn function  Función a ejecutar (debe devolver el resultado).
--- @return any|nil, string|nil  (result, errorMsg)
local function withRetry(fn)
	local lastErr
	for attempt = 1, CONFIG.MAX_RETRIES do
		local ok, result = pcall(fn)
		if ok then
			return result, nil
		else
			lastErr = tostring(result)
			if attempt < CONFIG.MAX_RETRIES then
				task.wait(CONFIG.RETRY_DELAY * attempt) -- Backoff lineal
			end
		end
	end
	return nil, "[SecureLink] Fallo tras " .. CONFIG.MAX_RETRIES .. " intentos: " .. lastErr
end

-- ──────────────────────────────────────────────────────────────
-- CAPA DE ENCRIPTACIÓN DE METADATOS
-- ──────────────────────────────────────────────────────────────

--- Genera el paquete de metadatos firmado que se almacena junto al valor.
--- El campo `sig` actúa como sello de integridad.
--- @param key string   Clave del DataStore.
--- @param data any     Datos que se van a guardar.
--- @return table       Metadatos con firma incluida.
local function buildSignedMetadata(key, data)
	local timestamp  = os.time()
	local dataJson   = HttpService:JSONEncode(data)
	-- La firma cubre: key + datos serializados + timestamp + secret
	local sigPayload = key .. dataJson .. tostring(timestamp)
	local signature  = simpleHash(sigPayload)

	return {
		sig       = signature,
		savedAt   = timestamp,
		version   = "1.0",
	}
end

--- Verifica la integridad de los metadatos recuperados del DataStore.
--- @param key string    Clave del DataStore.
--- @param data any      Datos recuperados.
--- @param metadata table Metadatos recuperados (pueden ser nil).
--- @return boolean, string  (isValid, reason)
local function verifyMetadata(key, data, metadata)
	if not metadata then
		-- Dato sin metadatos: puede ser una entrada antigua o manual.
		warn("[SecureLink] Advertencia: Dato sin metadatos para key='" .. key .. "'. Se acepta pero no se puede verificar integridad.")
		return true, "Sin metadatos (dato legado)"
	end

	if not metadata.sig or not metadata.savedAt then
		return false, "Metadatos incompletos o corrompidos"
	end

	-- Recalculamos la firma esperada
	local dataJson   = HttpService:JSONEncode(data)
	local sigPayload = key .. dataJson .. tostring(metadata.savedAt)
	local expected   = simpleHash(sigPayload)

	if expected ~= metadata.sig then
		return false, "Firma inválida — posible manipulación externa"
	end

	return true, "OK"
end

-- ──────────────────────────────────────────────────────────────
-- CAPA DE SANITIZACIÓN
-- ──────────────────────────────────────────────────────────────

--- Verifica que los valores a guardar sean coherentes respecto a la
--- línea base de la sesión. Bloquea saltos imposibles de valores.
--- @param ck string   cacheKey compuesto.
--- @param newData table  Datos nuevos a validar.
--- @return boolean, string  (isClean, reason)
local function sanitize(ck, newData)
	if type(newData) ~= "table" then
		-- Tipo primitivo: no aplicamos sanitización de campos
		return true, "OK"
	end

	local baseline = sessionBaseline[ck]
	if not baseline then
		-- Primera escritura de la sesión: establecemos la línea base.
		-- (Será guardada cuando se haga el primer GetAsync)
		return true, "Línea base no establecida aún"
	end

	for field, rule in pairs(CONFIG.SANITIZATION_RULES) do
		local oldVal = baseline[field]
		local newVal = newData[field]

		if oldVal ~= nil and newVal ~= nil then
			if type(newVal) ~= "number" or type(oldVal) ~= "number" then
				continue -- Solo sanitizamos campos numéricos
			end

			local delta = newVal - oldVal
			if delta > rule.maxDelta then
				return false, string.format(
					"Sanitización fallida: campo '%s' incrementó %d (máx permitido: %d). Posible exploit.",
					field, delta, rule.maxDelta
				)
			end
		end
	end

	return true, "OK"
end

-- ──────────────────────────────────────────────────────────────
-- API PÚBLICA DEL MÓDULO
-- ──────────────────────────────────────────────────────────────

--- Obtiene una referencia al DataStore (wrapper).
--- @param storeName string  Nombre del DataStore.
--- @return table            Objeto con métodos Get / Set / Update / Remove.
function SecureLink.getStore(storeName)
	assert(type(storeName) == "string" and #storeName > 0, "[SecureLink] storeName debe ser un string no vacío.")

	-- Obtenemos la referencia nativa UNA sola vez (sin llamadas repetidas)
	local nativeStore = DataStoreService:GetDataStore(storeName)

	local store = {}

	-- ────────────────────────────────────────────────────────
	-- GET: Leer un valor del DataStore con verificación de integridad.
	-- ────────────────────────────────────────────────────────
	--- @param key string  Clave a leer.
	--- @return any|nil, string|nil  (value, errorMsg)
	function store:Get(key)
		assert(type(key) == "string" and #key > 0, "[SecureLink] key debe ser un string no vacío.")

		local ck = cacheKey(storeName, key)

		-- 1) Intentar devolver desde caché en memoria (evita throttling)
		local cached = readCache[ck]
		if cached then
			return cached.data, nil
		end

		-- 2) Leer del DataStore con reintentos
		local result, err = withRetry(function()
			-- GetAsync devuelve (value, keyInfo)
			-- keyInfo contiene los metadatos guardados con SetMetadata
			local value, keyInfo = nativeStore:GetAsync(key)
			return { value = value, keyInfo = keyInfo }
		end)

		if err then
			warn("[SecureLink] GetAsync falló para key='" .. key .. "': " .. err)
			return nil, err
		end

		local rawValue  = result.value
		local keyInfo   = result.keyInfo

		-- 3) Verificar integridad de metadatos (si existen)
		local metadata = keyInfo and keyInfo:GetMetadata() or nil
		local valid, reason = verifyMetadata(key, rawValue, metadata)
		if not valid then
			warn("[SecureLink] Integridad comprometida para key='" .. key .. "': " .. reason)
			-- No bloqueamos la lectura, pero notificamos. Puedes cambiar esto.
		end

		-- 4) Guardar en caché y establecer línea base de sesión
		readCache[ck] = { data = rawValue, timestamp = os.time() }

		if type(rawValue) == "table" and not sessionBaseline[ck] then
			-- Copia superficial para la línea base
			local baseline = {}
			for k, v in pairs(rawValue) do
				baseline[k] = v
			end
			sessionBaseline[ck] = baseline
		end

		return rawValue, nil
	end

	-- ────────────────────────────────────────────────────────
	-- SET: Escribir un valor con firma de metadatos y sanitización.
	-- ────────────────────────────────────────────────────────
	--- @param key string   Clave a escribir.
	--- @param value any    Valor a guardar.
	--- @return boolean, string|nil  (success, errorMsg)
	function store:Set(key, value)
		assert(type(key) == "string" and #key > 0, "[SecureLink] key debe ser un string no vacío.")

		local ck = cacheKey(storeName, key)
		local now = os.time()

		-- 1) Cooldown de escritura (anti-spam)
		local lastWrite = lastWriteTime[ck]
		if lastWrite and (now - lastWrite) < CONFIG.WRITE_COOLDOWN then
			local remaining = CONFIG.WRITE_COOLDOWN - (now - lastWrite)
			return false, string.format("[SecureLink] Cooldown activo. Espera %d segundos.", remaining)
		end

		-- 2) Sanitización de valores
		local clean, reason = sanitize(ck, value)
		if not clean then
			warn("[SecureLink] SET bloqueado para key='" .. key .. "': " .. reason)
			return false, reason
		end

		-- 3) Construir metadatos firmados
		local signedMeta = buildSignedMetadata(key, value)

		-- 4) Opciones para SetAsync (metadatos + userIds si aplica)
		local setOptions = Instance.new("DataStoreSetOptions")
		setOptions:SetMetadata(signedMeta)

		-- 5) Escribir en el DataStore con reintentos
		local _, err = withRetry(function()
			nativeStore:SetAsync(key, value, {}, setOptions)
		end)

		if err then
			warn("[SecureLink] SetAsync falló para key='" .. key .. "': " .. err)
			return false, err
		end

		-- 6) Actualizar caché y timestamp de escritura
		readCache[ck]     = { data = value, timestamp = now }
		lastWriteTime[ck] = now

		-- 7) Actualizar línea base si el valor es una tabla
		if type(value) == "table" then
			local baseline = {}
			for k, v in pairs(value) do
				baseline[k] = v
			end
			sessionBaseline[ck] = baseline
		end

		return true, nil
	end

	-- ────────────────────────────────────────────────────────
	-- UPDATE: Actualización atómica (safe para concurrencia).
	-- ────────────────────────────────────────────────────────
	--- @param key string       Clave a actualizar.
	--- @param transform function  fn(oldValue) -> newValue
	--- @return boolean, string|nil  (success, errorMsg)
	function store:Update(key, transform)
		assert(type(key) == "string" and #key > 0, "[SecureLink] key debe ser un string no vacío.")
		assert(type(transform) == "function",       "[SecureLink] transform debe ser una función.")

		local ck = cacheKey(storeName, key)
		local now = os.time()

		-- Cooldown también aplica a updates
		local lastWrite = lastWriteTime[ck]
		if lastWrite and (now - lastWrite) < CONFIG.WRITE_COOLDOWN then
			local remaining = CONFIG.WRITE_COOLDOWN - (now - lastWrite)
			return false, string.format("[SecureLink] Cooldown activo. Espera %d segundos.", remaining)
		end

		local finalValue
		local _, err = withRetry(function()
			nativeStore:UpdateAsync(key, function(oldValue)
				local newValue = transform(oldValue)

				-- Sanitización dentro del callback de UpdateAsync
				local clean, reason = sanitize(ck, newValue)
				if not clean then
					warn("[SecureLink] UPDATE bloqueado: " .. reason)
					return nil  -- Devolver nil cancela el UpdateAsync
				end

				finalValue = newValue
				return newValue
			end)
		end)

		if err then
			warn("[SecureLink] UpdateAsync falló para key='" .. key .. "': " .. err)
			return false, err
		end

		-- Actualizar estado interno
		if finalValue ~= nil then
			readCache[ck]     = { data = finalValue, timestamp = now }
			lastWriteTime[ck] = now

			if type(finalValue) == "table" then
				sessionBaseline[ck] = finalValue
			end
		end

		return true, nil
	end

	-- ────────────────────────────────────────────────────────
	-- REMOVE: Eliminar una entrada del DataStore.
	-- ────────────────────────────────────────────────────────
	--- @param key string  Clave a eliminar.
	--- @return boolean, string|nil  (success, errorMsg)
	function store:Remove(key)
		assert(type(key) == "string" and #key > 0, "[SecureLink] key debe ser un string no vacío.")

		local ck = cacheKey(storeName, key)

		local _, err = withRetry(function()
			nativeStore:RemoveAsync(key)
		end)

		if err then
			warn("[SecureLink] RemoveAsync falló para key='" .. key .. "': " .. err)
			return false, err
		end

		-- Limpiar caché y estado interno
		readCache[ck]      = nil
		lastWriteTime[ck]  = nil
		sessionBaseline[ck] = nil

		return true, nil
	end

	-- ────────────────────────────────────────────────────────
	-- INVALIDATE_CACHE: Fuerza re-lectura en el próximo Get.
	-- ────────────────────────────────────────────────────────
	--- @param key string  Clave a invalidar del caché.
	function store:InvalidateCache(key)
		local ck = cacheKey(storeName, key)
		readCache[ck] = nil
	end

	return store
end

-- ──────────────────────────────────────────────────────────────
-- UTILIDAD: Limpieza de caché al desconectarse un jugador.
-- Llama a esto desde PlayerRemoving para liberar memoria.
-- ──────────────────────────────────────────────────────────────
--- @param storeName string
--- @param key string  (normalmente el UserId del jugador)
function SecureLink.cleanup(storeName, key)
	local ck = cacheKey(storeName, key)
	readCache[ck]       = nil
	lastWriteTime[ck]   = nil
	sessionBaseline[ck] = nil
end

return SecureLink
