package applet

import lua "github.com/yuin/gopher-lua"

func (e *luaEngine) newLuaQRModule(L *lua.LState) *lua.LTable {
	mod := L.NewTable()
	mod.RawSetString("svg", L.NewFunction(func(L *lua.LState) int {
		text := L.CheckString(1)
		svg, err := renderQRSVG(text)
		if err != nil {
			L.Push(lua.LNil)
			L.Push(lua.LString(err.Error()))
			return 2
		}
		L.Push(lua.LString(svg))
		return 1
	}))
	mod.RawSetString("data_uri", L.NewFunction(func(L *lua.LState) int {
		text := L.CheckString(1)
		uri, err := qrDataURI(text)
		if err != nil {
			L.Push(lua.LNil)
			L.Push(lua.LString(err.Error()))
			return 2
		}
		L.Push(lua.LString(uri))
		return 1
	}))
	return mod
}
