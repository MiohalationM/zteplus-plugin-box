package applet

import (
	"encoding/json"

	lua "github.com/yuin/gopher-lua"
)

func (e *luaEngine) newLuaJSONModule(L *lua.LState) *lua.LTable {
	mod := L.NewTable()
	mod.RawSetString("decode", L.NewFunction(func(L *lua.LState) int {
		raw := L.CheckString(1)
		var doc any
		if err := json.Unmarshal([]byte(raw), &doc); err != nil {
			L.Push(lua.LNil)
			L.Push(lua.LString(err.Error()))
			return 2
		}
		L.Push(goToLua(L, doc))
		return 1
	}))
	mod.RawSetString("encode", L.NewFunction(func(L *lua.LState) int {
		val := L.CheckAny(1)
		goVal, err := luaToGo(val, 0)
		if err != nil {
			L.Push(lua.LNil)
			L.Push(lua.LString(err.Error()))
			return 2
		}
		raw, err := json.Marshal(goVal)
		if err != nil {
			L.Push(lua.LNil)
			L.Push(lua.LString(err.Error()))
			return 2
		}
		L.Push(lua.LString(string(raw)))
		return 1
	}))
	return mod
}

func (e *luaEngine) newLuaKVModule(L *lua.LState) *lua.LTable {
	mod := L.NewTable()
	mod.RawSetString("get", L.NewFunction(func(L *lua.LState) int {
		key := L.CheckString(1)
		v, ok, err := e.kv.Get(key)
		if err != nil {
			L.Push(lua.LNil)
			L.Push(lua.LString(err.Error()))
			return 2
		}
		if !ok {
			L.Push(lua.LNil)
			return 1
		}
		L.Push(goToLua(L, v))
		return 1
	}))
	mod.RawSetString("set", L.NewFunction(func(L *lua.LState) int {
		key := L.CheckString(1)
		goVal, err := luaToGo(L.CheckAny(2), 0)
		if err != nil {
			L.Push(lua.LBool(false))
			L.Push(lua.LString(err.Error()))
			return 2
		}
		if err := e.kv.Set(key, goVal); err != nil {
			L.Push(lua.LBool(false))
			L.Push(lua.LString(err.Error()))
			return 2
		}
		L.Push(lua.LBool(true))
		return 1
	}))
	mod.RawSetString("del", L.NewFunction(func(L *lua.LState) int {
		key := L.CheckString(1)
		if err := e.kv.Delete(key); err != nil {
			L.Push(lua.LBool(false))
			L.Push(lua.LString(err.Error()))
			return 2
		}
		L.Push(lua.LBool(true))
		return 1
	}))
	mod.RawSetString("all", L.NewFunction(func(L *lua.LState) int {
		m, err := e.kv.All()
		if err != nil {
			L.Push(lua.LNil)
			L.Push(lua.LString(err.Error()))
			return 2
		}
		L.Push(goToLua(L, m))
		return 1
	}))
	return mod
}

func (e *luaEngine) newLuaFSModule(L *lua.LState) *lua.LTable {
	const (
		maxLuaUSBFileBytes     = 4 << 20
		maxLuaRuntimeFileBytes = 4 << 20
	)
	mod := L.NewTable()
	mod.RawSetString("read_data", L.NewFunction(func(L *lua.LState) int {
		rel := L.CheckString(1)
		data, err := readScopedFile(e.dataDir, rel, defaultMaxDataFileBytes)
		if err != nil {
			L.Push(lua.LNil)
			L.Push(lua.LString(err.Error()))
			return 2
		}
		L.Push(lua.LString(string(data)))
		return 1
	}))
	mod.RawSetString("write_data", L.NewFunction(func(L *lua.LState) int {
		rel := L.CheckString(1)
		content := L.CheckString(2)
		if err := writeScopedFileAtomic(e.dataDir, rel, []byte(content), defaultMaxDataFileBytes); err != nil {
			L.Push(lua.LBool(false))
			L.Push(lua.LString(err.Error()))
			return 2
		}
		L.Push(lua.LBool(true))
		return 1
	}))
	mod.RawSetString("remove_data", L.NewFunction(func(L *lua.LState) int {
		rel := L.CheckString(1)
		if err := removeScopedFile(e.dataDir, rel); err != nil {
			L.Push(lua.LBool(false))
			L.Push(lua.LString(err.Error()))
			return 2
		}
		L.Push(lua.LBool(true))
		return 1
	}))
	mod.RawSetString("list_data", L.NewFunction(func(L *lua.LState) int {
		rel := L.OptString(1, ".")
		items, err := listScopedDir(e.dataDir, rel)
		if err != nil {
			L.Push(lua.LNil)
			L.Push(lua.LString(err.Error()))
			return 2
		}
		L.Push(goToLua(L, items))
		return 1
	}))
	mod.RawSetString("read_pkg", L.NewFunction(func(L *lua.LState) int {
		rel := L.CheckString(1)
		data, err := readScopedFile(e.pkgDirAbs, rel, defaultMaxDataFileBytes)
		if err != nil {
			L.Push(lua.LNil)
			L.Push(lua.LString(err.Error()))
			return 2
		}
		L.Push(lua.LString(string(data)))
		return 1
	}))

	// Isolated USB plugin data directory ($RPKG_USB_DATA_DIR, >= 64 MiB reserve).
	mod.RawSetString("usb_available", L.NewFunction(func(L *lua.LState) int {
		L.Push(lua.LBool(e.usbDataDir != ""))
		return 1
	}))
	mod.RawSetString("read_usb", L.NewFunction(func(L *lua.LState) int {
		if e.usbDataDir == "" {
			L.Push(lua.LNil)
			L.Push(lua.LString("USB 数据目录不可用（未绑定或未分配 RPKG_USB_DATA_DIR）"))
			return 2
		}
		data, err := readScopedFile(e.usbDataDir, L.CheckString(1), maxLuaUSBFileBytes)
		if err != nil {
			L.Push(lua.LNil)
			L.Push(lua.LString(err.Error()))
			return 2
		}
		L.Push(lua.LString(string(data)))
		return 1
	}))
	mod.RawSetString("write_usb", L.NewFunction(func(L *lua.LState) int {
		if e.usbDataDir == "" {
			L.Push(lua.LBool(false))
			L.Push(lua.LString("USB 数据目录不可用（未绑定或未分配 RPKG_USB_DATA_DIR）"))
			return 2
		}
		if err := writeScopedFileAtomicWithReserve(e.usbDataDir, L.CheckString(1), []byte(L.CheckString(2)), maxLuaUSBFileBytes, usbStorageReserve); err != nil {
			L.Push(lua.LBool(false))
			L.Push(lua.LString(err.Error()))
			return 2
		}
		L.Push(lua.LBool(true))
		return 1
	}))
	mod.RawSetString("remove_usb", L.NewFunction(func(L *lua.LState) int {
		if e.usbDataDir == "" {
			L.Push(lua.LBool(false))
			L.Push(lua.LString("USB 数据目录不可用（未绑定或未分配 RPKG_USB_DATA_DIR）"))
			return 2
		}
		if err := removeScopedFile(e.usbDataDir, L.CheckString(1)); err != nil {
			L.Push(lua.LBool(false))
			L.Push(lua.LString(err.Error()))
			return 2
		}
		L.Push(lua.LBool(true))
		return 1
	}))
	mod.RawSetString("list_usb", L.NewFunction(func(L *lua.LState) int {
		if e.usbDataDir == "" {
			L.Push(lua.LNil)
			L.Push(lua.LString("USB 数据目录不可用（未绑定或未分配 RPKG_USB_DATA_DIR）"))
			return 2
		}
		items, err := listScopedDir(e.usbDataDir, L.OptString(1, "."))
		if err != nil {
			L.Push(lua.LNil)
			L.Push(lua.LString(err.Error()))
			return 2
		}
		L.Push(goToLua(L, items))
		return 1
	}))

	// Volatile tmpfs runtime directory ($RPKG_RUNTIME_DIR, >= 8 MiB reserve, zero flash wear).
	mod.RawSetString("runtime_available", L.NewFunction(func(L *lua.LState) int {
		L.Push(lua.LBool(e.runtimeDir != ""))
		return 1
	}))
	mod.RawSetString("read_runtime", L.NewFunction(func(L *lua.LState) int {
		if e.runtimeDir == "" {
			L.Push(lua.LNil)
			L.Push(lua.LString("临时运行目录不可用（未配置 RPKG_RUNTIME_DIR）"))
			return 2
		}
		data, err := readScopedFile(e.runtimeDir, L.CheckString(1), maxLuaRuntimeFileBytes)
		if err != nil {
			L.Push(lua.LNil)
			L.Push(lua.LString(err.Error()))
			return 2
		}
		L.Push(lua.LString(string(data)))
		return 1
	}))
	mod.RawSetString("write_runtime", L.NewFunction(func(L *lua.LState) int {
		if e.runtimeDir == "" {
			L.Push(lua.LBool(false))
			L.Push(lua.LString("临时运行目录不可用（未配置 RPKG_RUNTIME_DIR）"))
			return 2
		}
		if err := writeScopedFileAtomicWithReserve(e.runtimeDir, L.CheckString(1), []byte(L.CheckString(2)), maxLuaRuntimeFileBytes, tmpfsRuntimeReserve); err != nil {
			L.Push(lua.LBool(false))
			L.Push(lua.LString(err.Error()))
			return 2
		}
		L.Push(lua.LBool(true))
		return 1
	}))
	mod.RawSetString("remove_runtime", L.NewFunction(func(L *lua.LState) int {
		if e.runtimeDir == "" {
			L.Push(lua.LBool(false))
			L.Push(lua.LString("临时运行目录不可用（未配置 RPKG_RUNTIME_DIR）"))
			return 2
		}
		if err := removeScopedFile(e.runtimeDir, L.CheckString(1)); err != nil {
			L.Push(lua.LBool(false))
			L.Push(lua.LString(err.Error()))
			return 2
		}
		L.Push(lua.LBool(true))
		return 1
	}))
	mod.RawSetString("list_runtime", L.NewFunction(func(L *lua.LState) int {
		if e.runtimeDir == "" {
			L.Push(lua.LNil)
			L.Push(lua.LString("临时运行目录不可用（未配置 RPKG_RUNTIME_DIR）"))
			return 2
		}
		items, err := listScopedDir(e.runtimeDir, L.OptString(1, "."))
		if err != nil {
			L.Push(lua.LNil)
			L.Push(lua.LString(err.Error()))
			return 2
		}
		L.Push(goToLua(L, items))
		return 1
	}))
	return mod
}
