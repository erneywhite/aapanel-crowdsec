local utils = require "plugins.crowdsec.utils"


local M = {_TYPE='module', _NAME='ban.funcs', _VERSION='1.0-0'}

M.template_str = ""
M.redirect_location = ""
M.ret_code = ngx.HTTP_FORBIDDEN
M.assets = {}
M.ASSET_PREFIX = "/csw-ban-assets/"
local ASSET_TYPES = { ["ban.css"] = "text/css; charset=utf-8", ["ban.js"] = "application/javascript; charset=utf-8",
                      ["captcha.js"] = "application/javascript; charset=utf-8" }


function M.new(template_path, redirect_location, ret_code)
    M.redirect_location = redirect_location

    ret_code_ok = false
    if ret_code ~= nil and ret_code ~= 0 and ret_code ~= "" then
        for k, v in pairs(utils.HTTP_CODE) do
            if k == ret_code then
                M.ret_code = utils.HTTP_CODE[ret_code]
                ret_code_ok = true
                break
            end
        end
        if ret_code_ok == false then
            ngx.log(ngx.ERR, "RET_CODE '" .. ret_code .. "' is not supported, using default HTTP code " .. M.ret_code)
        end
    end

    template_file_ok = false
    if (template_path ~= nil and template_path ~= "" and utils.file_exist(template_path) == true) then
        M.template_str = utils.read_file(template_path)
        if M.template_str ~= nil then
            template_file_ok = true
        end
    end

    -- aaPanel CrowdSec WAF: стили и скрипт страницы лежат рядом с шаблоном и отдаются с того же домена,
    -- потому что Content-Security-Policy сайта (style-src 'self') запрещает встроенные <style> и <script>
    if template_file_ok then
        local dir = template_path:match("^(.*)/[^/]*$") or "."
        for _, name in ipairs({"ban.css", "ban.js", "captcha.js"}) do
            local f = dir .. "/" .. name
            if utils.file_exist(f) then M.assets[name] = utils.read_file(f) end
        end
    end

    if template_file_ok == false and (M.redirect_location == nil or M.redirect_location == "") then
        ngx.log(ngx.ERR, "BAN_TEMPLATE_PATH and REDIRECT_LOCATION variable are empty, will return HTTP " .. M.ret_code  .. " for ban decisions")
    end

    return nil
end



-- aaPanel CrowdSec WAF: адрес, сайт, запрос и время в странице бана. Путь и Host приходят от посетителя,
-- поэтому всё экранируется, а длинный путь обрезается: страница не должна стать способом внедрить разметку.
local function html_escape(v)
    v = tostring(v or "")
    return (v:gsub("[&<>\"']", { ["&"] = "&amp;", ["<"] = "&lt;", [">"] = "&gt;", ['"'] = "&quot;", ["'"] = "&#39;" }))
end

-- Стили и скрипты страниц бана и капчи: забаненный и тот, кому показана капча, получают их отсюда.
-- Возвращает true, если запрос был за таким файлом и ответ уже отдан.
function M.serve_asset()
    local uri = ngx.var.uri or ""
    if uri:sub(1, #M.ASSET_PREFIX) ~= M.ASSET_PREFIX then return false end
    local name = uri:sub(#M.ASSET_PREFIX + 1)
    if M.assets[name] == nil then return false end
    ngx.header.content_type = ASSET_TYPES[name]
    ngx.header.cache_control = "no-cache"
    ngx.status = ngx.HTTP_OK
    ngx.say(M.assets[name])
    ngx.exit(ngx.HTTP_OK)
    return true
end

function M.render()
    local uri = ngx.var.request_uri or ""
    if #uri > 120 then uri = uri:sub(1, 117) .. "..." end
    local values = {
        ip = ngx.var.remote_addr,
        host = ngx.var.host,
        uri = uri,
        time = os.date("%d.%m.%Y %H:%M:%S", ngx.time()),
    }
    return (M.template_str:gsub("{{(%w+)}}", function(k)
        if values[k] ~= nil then return html_escape(values[k]) end
        return "{{" .. k .. "}}"
    end))
end

function M.apply(...)
    local args = {...}
    local ret_code = args[1]

    ngx.log(ngx.DEBUG, "args:" .. tostring(args[1]))

    local status = 0
    if ret_code ~= nil then
        status = ret_code
    else
        status = M.ret_code
    end

    ngx.log(ngx.DEBUG, "BAN: status=" .. status .. ", redirect_location=" .. M.redirect_location .. ", template_str=" .. M.template_str)
    if M.redirect_location ~= "" then
        ngx.redirect(M.redirect_location)
        return
    end
    -- запросы забаненного за стилями и скриптом самой страницы бана
    if M.serve_asset() then return end
    if M.template_str ~= "" then
        ngx.header.content_type = "text/html; charset=utf-8"
        ngx.header.cache_control = "no-cache"
        ngx.status = status
        ngx.say(M.render())
        ngx.exit(status)
        return
    end
 
    ngx.exit(status)

    return
end

return M
