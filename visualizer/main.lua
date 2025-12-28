-- ==============================
-- CLU Visualizer (single-file monolithic) 
--December 20 , 2025
--Copyright (C) 2025 Alonso Velázquez Morfin
-- Yes, I used AI, and so? I am not a computer scientist. i am an industrial engineer, i did this project as a hobby. 
-- ==============================
local CLU_VERSION = "CLU 0.1.0-alpha"

local json = require("runtime.json") -- dkjson
local exe = nil
local nodes = {}
local exeName = "EXE"
local hoveredNode = nil
local selectedNode = nil
local panelWidth = 300
local panelPadding = 16

local centerX, centerY
-- Console state
local console = {
    active = false,
    input = "",
    message = "Enter .exe file path and press Enter",
    height = 140,
    cwd = ""
}
-- Camera state
local cam = {
    x = 0,
    y = 0,
    zoom = 1.0,
    dragging = false,
    lastX = 0,
    lastY = 0
}

local function getCWD()
    local cmd
    if love.system.getOS() == "Windows" then
        cmd = "cd"
    else
        cmd = "pwd"
    end

    local p = io.popen(cmd)
    if not p then return "" end

    local cwd = p:read("*l") or ""
    p:close()

    return cwd
end

local function resolveExePath(p)
    if p:match("^%a:[/\\]") then
        return p -- absoluto
    end

    local base = love.filesystem.getSourceBaseDirectory()
    return base .. "/" .. p
end

local f = io.open("../output.json", "r")

function runCLU(path)
    if path == "" then return end

    local base = love.filesystem.getSourceBaseDirectory()
    local cluExe = base .. "/clu.exe"
    local targetExe = base .. "/" .. path
    local jsonPath = base .. "/output.json"

    console.message = "Analyzing: " .. targetExe

    local cmd =
        'cmd /c start "" /wait "' .. cluExe .. '" "' .. targetExe .. '"'
    os.execute(cmd)

    local f = io.open(jsonPath, "r")
    if f then
        f:close()
        reloadJSON()
        console.message = "Analysis complete"
    else
        console.message =
            "CLU did not produce output.json.\nExecution failed."
    end
end




function love.keypressed(key)
    local ctrl = love.keyboard.isDown("lctrl", "rctrl")

    -- Paste from clipboard
    if ctrl and key == "v" then
        local clip = love.system.getClipboardText()
        if clip then
            console.input = console.input .. clip
        end
        return
    end
    -- Toggle consola
    if key == "f1" then
        console.active = not console.active
        return
    end

    if console.active then
        if key == "backspace" then
            console.input = console.input:sub(1, -2)
        elseif key == "return" then
            runCLU(console.input)
            console.input = ""
        end
    end
end

function love.textinput(t)
    if console.active then
        console.input = console.input .. t
    end
end
-- ------------------------------
-- Helpers
-- ------------------------------


local function lerp(a, b, t)
    return a + (b - a) * t
end

local function entropyColor(e)
    -- 0 → azul, 8 → rojo
    local t = math.min(e / 8, 1)
    return
        lerp(0.2, 1.0, t),
        lerp(0.6, 0.1, t),
        lerp(1.0, 0.1, t)
end
function love.resize(w, h)
    centerX = w / 2
    centerY = h / 2
end
local function entropyHint(e)
    if e < 3.5 then
        return "Very low, (structured data)"
    elseif e < 6 then
        return "Normal, (code or data)"
    elseif e < 7.2 then
        return "High, possible compression"
    else
        return "Very high, possible obfuscation"
    end
end

local function sectionAssessment(s)
    local issues = {}

    -- RWX section (muy sospechoso)
    if s.read and s.write and s.execute then
        table.insert(issues, "RWX section (highly suspicious)")
    end

    -- Write + Execute (también sospechoso)
    if s.write and s.execute and not s.read then
        table.insert(issues, "Write + Execute permissions")
    end

    -- Entropía alta
    if s.entropy >= 7.2 then
        table.insert(issues, "Very high entropy (possible packing)")
    elseif s.entropy >= 6.8 then
        table.insert(issues, "High entropy")
    end

    if #issues == 0 then
        return "Normal section", nil
    end

    return "Suspicious section", issues
end

local function binaryAssessment()
    if not exe or not exe.sections then
        return "unknown", 0.5, 0.5, 0.5
    end

    local suspicious = 0
    local severe = 0

    for _, s in ipairs(exe.sections) do
        local status, issues = sectionAssessment(s)

        if status == "Suspicious section" then
            suspicious = suspicious + 1
        end

        if issues then
            for _, msg in ipairs(issues) do
                if msg:find("RWX") then
                    severe = severe + 1
                end
            end
        end
    end

    -- Muy sospechoso
    if severe > 0 then
        return "high risk", 1.0, 0.25, 0.25
    end

    -- Sospechoso
    if suspicious > 0 then
        return "medium risk", 1.0, 0.85, 0.2
    end

    -- Normal
    return "low risk", 0.3, 0.9, 0.4
end

local function sectionNarrative(s)
    local status, issues = sectionAssessment(s)

    -- Caso normal
    if status == "Normal section" then
        return
            "This section shows characteristics typical for its type. "
            .. "The entropy level suggests structured or expected content, "
            .. "and no strong indicators of obfuscation or packing are present."
    end

    -- Caso sospechoso
    local text =
        "This section exhibits characteristics that deviate from typical expectations. "

    if issues then
        for _, issue in ipairs(issues) do
            if issue:find("entropy") then
                text = text ..
                    "The entropy level is unusually high, which may indicate compression, "
                    .. "encryption, or packing techniques. "
            elseif issue:find("RWX") then
                text = text ..
                    "The section has read, write, and execute permissions, "
                    .. "a combination often associated with loaders or shellcode. "
            elseif issue:find("Write %+") then
                text = text ..
                    "Write and execute permissions are present, which is uncommon "
                    .. "for standard executable sections. "
            end
        end
    end

    return text
end


local function isEntryPointSection(s)
    if not exe or not exe.file or not exe.file.entry_point then
        return false
    end

    local ep = exe.file.entry_point

    -- El entry point es un RVA
    return ep >= (s.virtualAddress or 0)
       and ep <  (s.virtualAddress or 0) + (s.virtualSize or 0)
end

local function importSummary()
    if not exe or not exe.imports then
        return {}
    end

    local summary = {}
    for _, imp in ipairs(exe.imports) do
        table.insert(summary, {
            dll = imp.dll,
            count = #(imp.functions or {})
        })
    end

    return summary
end

local function globalSummary()
    if not exe then return nil end

    local summary = {}

    summary.name = exe.file.path:match("([^/\\]+)$") or exe.file.path
    summary.arch = exe.file.architecture
    summary.sections = #(exe.sections or {})
    summary.imports = #(exe.imports or {})

    local riskLabel, r, g, b = binaryAssessment()
    summary.risk = riskLabel
    summary.color = { r, g, b }

    -- Señales rápidas
    summary.hasRWX = false
    summary.highEntropy = false
    summary.entryOutsideText = false

    for _, s in ipairs(exe.sections or {}) do
        if s.read and s.write and s.execute then
            summary.hasRWX = true
        end
        if s.entropy and s.entropy >= 7.2 then
            summary.highEntropy = true
        end
        if isEntryPointSection(s) and s.name ~= ".text" then
            summary.entryOutsideText = true
        end
    end

    return summary
end

local function hasImport(dllName, funcName)
    if not exe or not exe.imports then return false end

    for _, imp in ipairs(exe.imports) do
        if imp.dll:lower() == dllName:lower() then
            for _, fn in ipairs(imp.functions or {}) do
                if fn:lower() == funcName:lower() then
                    return true
                end
            end
        end
    end

    return false
end

local function hasAnyImport(dllName, funcs)
    for _, fn in ipairs(funcs) do
        if hasImport(dllName, fn) then
            return true
        end
    end
    return false
end


local function hasImportLike(dllFragment, funcs)
    if not exe or not exe.imports then return false end

    dllFragment = dllFragment:lower()

    for _, imp in ipairs(exe.imports) do
        if imp.dll:lower():find(dllFragment, 1, true) then
            for _, fn in ipairs(funcs) do
                for _, f in ipairs(imp.functions or {}) do
                    if f:lower() == fn:lower() then
                        return true
                    end
                end
            end
        end
    end

    return false
end
local function newCapability(name)
    return {
        name = name,
        reasons = {}
    }
end

local function addReason(cap, dll, fn)
    table.insert(cap.reasons, {
        dll = dll,
        fn = fn
    })
end
local function collectImportsLike(dllFragment, funcs)
    local hits = {}

    if not exe or not exe.imports then return hits end

    dllFragment = dllFragment:lower()

    for _, imp in ipairs(exe.imports) do
        if imp.dll:lower():find(dllFragment, 1, true) then
            for _, f in ipairs(imp.functions or {}) do
                for _, fn in ipairs(funcs) do
                    if f:lower() == fn:lower() then
                        table.insert(hits, {
                            dll = imp.dll,
                            fn = f
                        })
                    end
                end
            end
        end
    end

    return hits
end


local function detectCapabilities()
    if not exe then return {} end

    local caps = {}

    -- FILE SYSTEM / PATH
    do
        local cap = newCapability("File system / path manipulation")

        local hits = collectImportsLike("api-ms-win-core-path", {
            "PathCchCombine",
            "PathCchRemoveFileSpec"
        })

        for _, h in ipairs(hits) do
            addReason(cap, h.dll, h.fn)
        end

        if #cap.reasons > 0 then
            table.insert(caps, cap)
        end
    end

    -- PROCESS CREATION
    do
        local cap = newCapability("Process creation")

        local hits = collectImportsLike("kernel32", {
            "CreateProcessA",
            "CreateProcessW"
        })

        local hits2 = collectImportsLike("shell32", {
            "ShellExecuteA",
            "ShellExecuteW"
        })

        for _, h in ipairs(hits) do addReason(cap, h.dll, h.fn) end
        for _, h in ipairs(hits2) do addReason(cap, h.dll, h.fn) end

        if #cap.reasons > 0 then
            table.insert(caps, cap)
        end
    end

    -- NETWORK
    do
        local cap = newCapability("Network communication")

        local hits = collectImportsLike("ws2_32", {
            "connect", "send", "recv"
        })

        local hits2 = collectImportsLike("wininet", {
            "InternetOpenA",
            "InternetOpenW"
        })

        for _, h in ipairs(hits) do addReason(cap, h.dll, h.fn) end
        for _, h in ipairs(hits2) do addReason(cap, h.dll, h.fn) end

        if #cap.reasons > 0 then
            table.insert(caps, cap)
        end
    end

    return caps
end

local function safeText(s)
    if type(s) ~= "string" then
        return ""
    end

    -- Eliminar bytes no válidos para UTF-8
    -- Reemplaza cualquier byte fuera de rango imprimible
    s = s:gsub("[^\x09\x0A\x0D\x20-\x7E]", "?")

    return s
end


--end helpers
-- ------------------------------
-- Build visual nodes
-- ------------------------------

local function buildNodes()
     if not exe or not exe.sections then
        nodes = {}
        return
    end
    nodes = {}

    local count = #exe.sections
    local radius = math.min(
        love.graphics.getWidth() - panelWidth,
        love.graphics.getHeight()
    ) * 0.35

    for i, s in ipairs(exe.sections) do
        local angle = (i / count) * math.pi * 2

        local node = {
            section = s,
            angle = angle,
            dist = radius,
            r = math.sqrt(s.size or 1) * 0.15,
            pulse = math.random() * math.pi * 2,
            isEntry = isEntryPointSection(s)
        }


        table.insert(nodes, node)
    end
end

function reloadJSON()
    local base = love.filesystem.getSourceBaseDirectory()
    local jsonPath = base .. "/output.json"

    local f = io.open(jsonPath, "r")
    if not f then
        console.message = "No analysis data found.\nRun clu first."
        exe = nil
        nodes = {}
        return
    end

    local content = f:read("*a")
    f:close()

    local decoded, err = json.decode(content)

    if not decoded then
        console.message = "Invalid analysis data.\nJSON parse failed."
        exe = nil
        nodes = {}
        return
    end

    -- Validar estructura mínima
    if not decoded.sections or type(decoded.sections) ~= "table" then
        console.message = "Invalid analysis data.\nMissing sections."
        exe = nil
        nodes = {}
        return
    end

    exe = decoded

    if exe.file and exe.file.path then
        exeName = exe.file.path:match("([^/\\]+)$") or exe.file.path
    else
        exeName = "EXE"
    end

    buildNodes()
end



-- ------------------------------
-- LÖVE callbacks
-- ------------------------------

function love.load()
    love.window.setTitle("CLU PE Visualizer")
    local iconData = love.image.newImageData("icon.jpeg")
    love.window.setIcon(iconData)

    love.graphics.setBackgroundColor(0.05, 0.05, 0.07)
    console.cwd = getCWD()
    love.window.setMode(1024, 768, {
        resizable = true,
        minwidth = 800,
        minheight = 600
    })

    -- Maximizar si la versión lo soporta
    if love.window.maximize then
        love.window.maximize()
    end

    centerX = love.graphics.getWidth() / 2
    centerY = love.graphics.getHeight() / 2

    -- ⬇ AQUÍ va reloadJSON
    --reloadJSON()
    console.message =
    "Enter .exe file path and press Enter\n"
    .. "Run analysis to load data"

end

local function flagsToString(s)
    local f = {}
    if s.read then table.insert(f, "R") end
    if s.write then table.insert(f, "W") end
    if s.execute then table.insert(f, "X") end
    return table.concat(f, " ")
end

function love.update(dt)
    for _, n in ipairs(nodes) do
        local speed = 1
    if n.isEntry then
        speed = 4
    elseif n.section.write then
        speed = 2
    end

    n.pulse = n.pulse + dt * speed

    end 
    hoveredNode = nil
    -- Si hay selección fija, el hover no la reemplaz
  
    local mx, my = love.mouse.getPosition()
    -- Convert screen → world
    mx = (mx - cam.x) / cam.zoom
    my = (my - cam.y) / cam.zoom
    for _, n in ipairs(nodes) do
        local px = centerX + math.cos(n.angle) * n.dist
        local py = centerY + math.sin(n.angle) * n.dist

        local dx = mx - px
        local dy = my - py
        local dist = math.sqrt(dx * dx + dy * dy)

        if dist <= n.r + 6 then
            hoveredNode = n
            break
        end
    end
    cam.x = math.max(-2000, math.min(2000, cam.x))
    cam.y = math.max(-2000, math.min(2000, cam.y))
end

function love.draw()
    -- ==========================
-- GLOBAL SUMMARY (HUD)
-- ==========================
local summary = globalSummary()
if summary then
    local x = 20
    local y = 20
    local line = 18

    -- Fondo sutil
    love.graphics.setColor(0.08, 0.08, 0.1, 0.85)
    love.graphics.rectangle("fill", x - 10, y - 10, 260, 140, 6, 6)

    -- Borde
    love.graphics.setColor(1, 1, 1, 0.15)
    love.graphics.rectangle("line", x - 10, y - 10, 260, 140, 6, 6)
    --version 
    love.graphics.setColor(0.6, 0.6, 0.7)
    love.graphics.print(CLU_VERSION, x, y)
    y = y + line
    -- Título (nombre del exe)
    love.graphics.setColor(1, 0.85, 0.2)
    love.graphics.print(safeText(summary.name), x, y)
    y = y + line

    -- Arquitectura
    love.graphics.setColor(0.9, 0.9, 0.9)
    love.graphics.print("Arch: " .. safeText(summary.arch), x, y)
    y = y + line

    love.graphics.print("Sections: " .. summary.sections, x, y)
    y = y + line

    love.graphics.print("Imports: " .. summary.imports, x, y)
    y = y + line

    -- Riesgo
    love.graphics.setColor(summary.color[1], summary.color[2], summary.color[3])
    love.graphics.print("Risk: " .. summary.risk, x, y)
    y = y + line
     -- Capabilities (with WHY)
    local caps = detectCapabilities()

    if #caps > 0 then
        love.graphics.setColor(0.85, 0.85, 0.9)
        love.graphics.print("Capabilities:", x, y)
        y = y + line

        for _, cap in ipairs(caps) do
            love.graphics.print("• " .. safeText(cap.name), x + 10, y)
            y = y + line

            love.graphics.setColor(0.7, 0.7, 0.8)
            for _, r in ipairs(cap.reasons) do
                love.graphics.print(
                    "- " .. safeText(r.fn) .. " (" .. safeText(r.dll) .. ")",
                    x + 20,
                    y
                )
                y = y + line
            end

            love.graphics.setColor(0.85, 0.85, 0.9)
        end
    end

    -- Indicadores
    love.graphics.setColor(0.85, 0.85, 0.9)
    if summary.hasRWX then
        love.graphics.print("• RWX section detected", x, y)
        y = y + line
    end
    if summary.highEntropy then
        love.graphics.print("• High entropy section", x, y)
        y = y + line
    end
    if summary.entryOutsideText then
        love.graphics.print("• Entry point outside .text", x, y)
        y = y + line
    end
end

    -- Apply camera transform
    love.graphics.push()
    love.graphics.translate(cam.x, cam.y)
    love.graphics.scale(cam.zoom)

    -- Central core
    -- Central core (semantic)
    local coreRadius = 22

    local riskLabel, r, g, b = binaryAssessment()

    -- Núcleo con color semántico
    love.graphics.setColor(r, g, b)
    love.graphics.circle("fill", centerX, centerY, coreRadius)


    -- Nombre del EXE debajo del círculo
    love.graphics.setColor(1, 0.85, 0.2) -- amarillo suave

    local font = love.graphics.getFont()
    local textW = font:getWidth(exeName)

    love.graphics.print(
        exeName,
        centerX - textW / 2,
        centerY + coreRadius + 6
    )

    local labelW = font:getWidth(riskLabel)

    love.graphics.setColor(r, g, b)
    love.graphics.print(
        riskLabel,
        centerX - labelW / 2,
        centerY + coreRadius + 22
    )


    -- Sections
    for _, n in ipairs(nodes) do
        local s = n.section

        local px = centerX + math.cos(n.angle) * n.dist
        local py = centerY + math.sin(n.angle) * n.dist

        local pulse = math.sin(n.pulse) * 2

        local r, g, b = entropyColor(s.entropy)

        -- Link
        love.graphics.setColor(r, g, b, 0.25)
        love.graphics.line(centerX, centerY, px, py)

        -- Node
        love.graphics.setColor(r, g, b)
        love.graphics.circle("fill", px, py, n.r + pulse)
        -- Entry Point highlight
        if n.isEntry then
            love.graphics.setColor(1, 1, 1)
            love.graphics.setLineWidth(3)
            love.graphics.circle("line", px, py, n.r + 10 + pulse)
            love.graphics.setLineWidth(1)
         end
        -- Selección fija (resaltado)
        if selectedNode == n then
            love.graphics.setColor(1, 1, 1)
            love.graphics.setLineWidth(2)
            love.graphics.circle("line", px, py, n.r + 10)
            love.graphics.setLineWidth(1)
        end
        -- Execute flag highlight
        if s.execute then
            love.graphics.setColor(1, 1, 1, 0.6)
            love.graphics.circle("line", px, py, n.r + 4)
        end

        -- Label
        love.graphics.setColor(1, 1, 1, 0.9)
        love.graphics.print(safeText(s.name), px - 12, py + n.r + 4)
    end
    love.graphics.pop()

    -- ==========================
    -- Side panel (fixed UI)
    -- ==========================
    if selectedNode then
    local s = selectedNode.section
    local w = love.graphics.getWidth()
    local h = love.graphics.getHeight()

    local x = w - panelWidth
    local y = 0

    -- Fondo
    love.graphics.setColor(0.08, 0.08, 0.1, 0.98)
    love.graphics.rectangle("fill", x, y, panelWidth, h)

    -- Borde
    love.graphics.setColor(1, 1, 1, 0.15)
    love.graphics.line(x, 0, x, h)

    -- Contenido
    local tx = x + panelPadding
    local ty = panelPadding

    love.graphics.setColor(1, 1, 1)
    love.graphics.print("SECTION", tx, ty)
    ty = ty + 22

    love.graphics.setColor(0.9, 0.9, 0.9)
    love.graphics.print("Name:", tx, ty)
    love.graphics.print(safeText(s.name), tx + 80, ty)
    ty = ty + 20

    love.graphics.print("Size:", tx, ty)
    love.graphics.print(s.size .. " bytes", tx + 80, ty)
    ty = ty + 20

    love.graphics.print("Entropy:", tx, ty)
    love.graphics.print(string.format("%.2f", s.entropy), tx + 80, ty)
    ty = ty + 18

    love.graphics.setColor(0.7, 0.7, 0.8)
    love.graphics.print(entropyHint(s.entropy), tx, ty)
    ty = ty + 28

    love.graphics.setColor(0.9, 0.9, 0.9)
    love.graphics.print("Flags:", tx, ty)
    love.graphics.print(safeText(flagsToString(s)), tx + 80, ty)
    ty = ty + 28

    if isEntryPointSection(s) then
    love.graphics.setColor(1.0, 0.85, 0.2)
    love.graphics.print("Entry Point section", tx, ty)
    ty = ty + 20
    end

    -- Assessment
    local status, issues = sectionAssessment(s)

    love.graphics.setColor(1, 1, 1)
    love.graphics.print("Status:", tx, ty)
    love.graphics.print(safeText(status), tx + 80, ty)
    ty = ty + 20

    if issues then
        love.graphics.setColor(1.0, 0.85, 0.2) -- amarillo
        for _, msg in ipairs(issues) do
            love.graphics.print("- " .. safeText(msg), tx, ty)
            ty = ty + 16
        end
    end


        -- Separador
         love.graphics.setColor(1, 1, 1, 0.1)
        love.graphics.line(tx, ty, x + panelWidth - panelPadding, ty)
        ty = ty + 20

        -- Interpretación contextual
        -- Interpretación contextual (dinámica)
    love.graphics.setColor(0.8, 0.8, 0.85)
        local descText = sectionNarrative(s)


    local descWidth = panelWidth - panelPadding * 2
    local _, wrappedLines = love.graphics.getFont():getWrap(descText, descWidth)
    local descHeight = #wrappedLines * love.graphics.getFont():getHeight()

    love.graphics.printf(
        descText,
        tx,
        ty,
        descWidth
    )

    -- ==========================
    -- IMPORTS PANEL
    -- =======================

    ty = ty + descHeight + 20

    love.graphics.setColor(1, 1, 1)
    love.graphics.print("IMPORTS", tx, ty)
    ty = ty + 22

    local imports = importSummary()

    if #imports == 0 then
        love.graphics.setColor(0.6, 0.6, 0.6)
        love.graphics.print("No imports found", tx, ty)
    else
        for _, imp in ipairs(imports) do
            love.graphics.setColor(0.85, 0.85, 0.9)
            love.graphics.print(
            string.format("- %s (%d)", safeText(imp.dll), imp.count),
            tx,
            ty
            )

            ty = ty + 18

            -- Evitar overflow del panel
            if ty > love.graphics.getHeight() - panelPadding then
                break
            end
        end
    end

    end

    -- TOOLTIPS
    if hoveredNode then
        local s = hoveredNode.section
        local mx, my = love.mouse.getPosition()

        local tooltipW = 220
        local tooltipH = 90
        local padding = 10

        -- Fondo
        love.graphics.setColor(0.1, 0.1, 0.12, 0.95)
        love.graphics.rectangle(
            "fill",
            mx + 14,
            my + 14,
            tooltipW,
            tooltipH,
            6,
            6
        )
        
        -- Borde
        love.graphics.setColor(1, 1, 1, 0.2)
        love.graphics.rectangle(
            "line",
            mx + 14,
            my + 14,
            tooltipW,
            tooltipH,
            6,
            6
        )

        -- Texto
        love.graphics.setColor(1, 1, 1)
        local tx = mx + 14 + padding
        local ty = my + 14 + padding

        love.graphics.print("Section: " .. safeText(s.name), tx, ty)
        love.graphics.print("Size: " .. s.size .. " bytes", tx, ty + 18)
        love.graphics.print(string.format("Entropy: %.2f", s.entropy), tx, ty + 36)
        love.graphics.print("Flags: " .. flagsToString(s), tx, ty + 54)

        --status
        local status, _ = sectionAssessment(s)
        love.graphics.print("Status: " .. safeText(status), tx, ty + 72)
    end
-- ==========================
-- Console UI
-- ==========================
if console.active then
    local w = love.graphics.getWidth()
    local h = love.graphics.getHeight()
    local y = h - console.height

    -- Fondo
    love.graphics.setColor(0.05, 0.05, 0.07, 0.95)
    love.graphics.rectangle("fill", 0, y, w, console.height)

    -- Borde superior
    love.graphics.setColor(1, 1, 1, 0.15)
    love.graphics.line(0, y, w, y)

    -- Texto
    love.graphics.setColor(1, 1, 1)
    love.graphics.setColor(0.8, 0.8, 0.8)
    love.graphics.print(safeText(console.cwd) .. ">", 20, y + 20)

    love.graphics.setColor(1, 1, 1)
    love.graphics.print(safeText(console.input), 20 + love.graphics.getFont():getWidth(console.cwd .. "> "), y + 20)


    love.graphics.setColor(0.7, 0.7, 0.8)
    love.graphics.print(safeText(console.message), 20, y + 50)

    love.graphics.setColor(0.5, 0.5, 0.5)
    love.graphics.print("F1 to toggle", w - 180, y + 20)
end
end

function love.wheelmoved(dx, dy)
    if console.active then return end

    if dy == 0 then return end

    local mx, my = love.mouse.getPosition()

    -- Convert mouse position to world space
    local wx = (mx - cam.x) / cam.zoom
    local wy = (my - cam.y) / cam.zoom

    local zoomFactor = 1 + dy * 0.1
    cam.zoom = math.max(0.3, math.min(3.0, cam.zoom * zoomFactor))

    -- Keep zoom centered on mouse
    cam.x = mx - wx * cam.zoom
    cam.y = my - wy * cam.zoom
end

function love.mousepressed(x, y, button)
    if console.active then return end
    if button ~= 1 then return end

    -- Convert screen → world
    local wx = (x - cam.x) / cam.zoom
    local wy = (y - cam.y) / cam.zoom

    -- Intentar seleccionar un nodo
    local clickedNode = nil

    for _, n in ipairs(nodes) do
        local px = centerX + math.cos(n.angle) * n.dist
        local py = centerY + math.sin(n.angle) * n.dist

        local dx = wx - px
        local dy = wy - py
        local dist = math.sqrt(dx * dx + dy * dy)

        if dist <= n.r + 6 then
            clickedNode = n
            break
        end
    end

    if clickedNode then
        -- Fijar selección
        selectedNode = clickedNode
        cam.dragging = false
    else
        -- Click en vacío: liberar selección y empezar pan
        selectedNode = nil
        cam.dragging = true
        cam.lastX = x
        cam.lastY = y
    end
end


function love.mousereleased(x, y, button)
    if button == 1 then
        cam.dragging = false
    end
end

function love.mousemoved(x, y, dx, dy)
    if cam.dragging then
        cam.x = cam.x + dx
        cam.y = cam.y + dy
    end
end 