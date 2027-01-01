package applet

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"sync"
)

const (
	defaultMaxDataFileBytes = 2 << 20 // 2 MiB max single plugin data file
	defaultMaxKVFileBytes   = 1 << 20 // 1 MiB max kv.json
)

var (
	errInsufficientSpace = errors.New("存储空间不足（需保留安全底线）")
	errPayloadTooLarge   = errors.New("上传体积超过限制")
)

func cleanRelPath(raw string) (string, error) {
	if raw == "" {
		return "", errors.New("路径不能为空")
	}
	if strings.ContainsRune(raw, 0) || strings.ContainsRune(raw, '\\') {
		return "", errors.New("路径包含非法字符")
	}
	for _, r := range raw {
		if r < 0x20 || r == 0x7f {
			return "", errors.New("路径包含控制字符")
		}
	}
	if strings.HasPrefix(raw, "/") {
		return "", errors.New("仅允许相对路径")
	}
	cleaned := path.Clean(raw)
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return "", errors.New("路径不得越出插件目录")
	}
	return cleaned, nil
}

func readScopedFile(baseDir, rel string, maxBytes int64) ([]byte, error) {
	if strings.TrimSpace(baseDir) == "" {
		return nil, errors.New("插件目录未配置")
	}
	clean, err := cleanRelPath(rel)
	if err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(baseDir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	f, err := root.Open(clean)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("目标不是普通文件")
	}
	if maxBytes <= 0 {
		maxBytes = defaultMaxDataFileBytes
	}
	if info.Size() > maxBytes {
		return nil, fmt.Errorf("文件体积超过限制（最大 %d 字节）", maxBytes)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("文件体积超过限制（最大 %d 字节）", maxBytes)
	}
	return data, nil
}

func writeScopedFileAtomic(baseDir, rel string, data []byte, maxBytes int64) error {
	return writeScopedFileAtomicWithReserve(baseDir, rel, data, maxBytes, 0)
}

func writeScopedFileAtomicWithReserve(baseDir, rel string, data []byte, maxBytes int64, reserve uint64) error {
	if strings.TrimSpace(baseDir) == "" {
		return errors.New("插件数据目录未配置")
	}
	clean, err := cleanRelPath(rel)
	if err != nil {
		return err
	}
	if maxBytes <= 0 {
		maxBytes = defaultMaxDataFileBytes
	}
	if int64(len(data)) > maxBytes {
		return fmt.Errorf("写入体积超过限制（最大 %d 字节）", maxBytes)
	}
	if err := checkSpaceWithReserve(baseDir, len(data), reserve); err != nil {
		return err
	}
	root, err := os.OpenRoot(baseDir)
	if err != nil {
		return err
	}
	defer root.Close()
	parent := path.Dir(clean)
	if parent != "." {
		if err := root.MkdirAll(parent, 0o700); err != nil {
			return err
		}
	}
	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return err
	}
	tmpRel := path.Join(parent, ".tmp-"+hex.EncodeToString(rnd[:]))
	if parent == "." {
		tmpRel = ".tmp-" + hex.EncodeToString(rnd[:])
	}
	f, err := root.OpenFile(tmpRel, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = root.Remove(tmpRel)
		}
	}()
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := root.Rename(tmpRel, clean); err != nil {
		return err
	}
	cleanup = false
	return nil
}

// streamScopedFileAtomic streams r into baseDir/rel via os.Root using a fixed
// 32 KiB buffer without holding the payload in RAM, enforcing maxBytes and the
// target filesystem's space reserve floor before committing via atomic rename.
func streamScopedFileAtomic(baseDir, rel string, r io.Reader, expectedSize, maxBytes int64, reserve uint64) (int64, string, error) {
	if strings.TrimSpace(baseDir) == "" {
		return 0, "", errors.New("目标目录未配置")
	}
	clean, err := cleanRelPath(rel)
	if err != nil {
		return 0, "", err
	}
	if maxBytes <= 0 {
		maxBytes = defaultMaxDataFileBytes
	}
	if expectedSize > maxBytes {
		return 0, "", fmt.Errorf("%w（最大 %d 字节）", errPayloadTooLarge, maxBytes)
	}
	preCheck := int(expectedSize)
	if preCheck < 0 {
		preCheck = 0
	}
	if err := checkSpaceWithReserve(baseDir, preCheck, reserve); err != nil {
		return 0, "", err
	}
	root, err := os.OpenRoot(baseDir)
	if err != nil {
		return 0, "", err
	}
	defer root.Close()
	parent := path.Dir(clean)
	if parent != "." {
		if err := root.MkdirAll(parent, 0o700); err != nil {
			return 0, "", err
		}
	}
	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return 0, "", err
	}
	tmpRel := path.Join(parent, ".tmp-"+hex.EncodeToString(rnd[:]))
	if parent == "." {
		tmpRel = ".tmp-" + hex.EncodeToString(rnd[:])
	}
	f, err := root.OpenFile(tmpRel, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return 0, "", err
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = root.Remove(tmpRel)
		}
	}()
	h := sha256.New()
	buf := make([]byte, 32<<10)
	var written int64
	var sinceCheck int64
	lr := io.LimitReader(r, maxBytes+1)
	for {
		n, rerr := lr.Read(buf)
		if n > 0 {
			written += int64(n)
			if written > maxBytes {
				_ = f.Close()
				return 0, "", fmt.Errorf("%w（最大 %d 字节）", errPayloadTooLarge, maxBytes)
			}
			sinceCheck += int64(n)
			if sinceCheck >= 256<<10 {
				if serr := checkSpaceWithReserve(baseDir, n, reserve); serr != nil {
					_ = f.Close()
					return 0, "", serr
				}
				sinceCheck = 0
			}
			if _, werr := f.Write(buf[:n]); werr != nil {
				_ = f.Close()
				return 0, "", werr
			}
			_, _ = h.Write(buf[:n])
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			_ = f.Close()
			return 0, "", rerr
		}
	}
	if err := checkSpaceWithReserve(baseDir, 0, reserve); err != nil {
		_ = f.Close()
		return 0, "", err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return 0, "", err
	}
	if err := f.Close(); err != nil {
		return 0, "", err
	}
	if err := root.Rename(tmpRel, clean); err != nil {
		return 0, "", err
	}
	cleanup = false
	return written, hex.EncodeToString(h.Sum(nil)), nil
}

func removeScopedFile(baseDir, rel string) error {
	if strings.TrimSpace(baseDir) == "" {
		return errors.New("插件数据目录未配置")
	}
	clean, err := cleanRelPath(rel)
	if err != nil {
		return err
	}
	root, err := os.OpenRoot(baseDir)
	if err != nil {
		return err
	}
	defer root.Close()
	if err := root.Remove(clean); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

func listScopedDir(baseDir, rel string) ([]string, error) {
	if strings.TrimSpace(baseDir) == "" {
		return nil, errors.New("插件目录未配置")
	}
	target := "."
	if strings.TrimSpace(rel) != "" && rel != "." {
		var err error
		target, err = cleanRelPath(rel)
		if err != nil {
			return nil, err
		}
	}
	root, err := os.OpenRoot(baseDir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	f, err := root.Open(target)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return []string{}, nil
		}
		return nil, err
	}
	defer f.Close()
	entries, err := f.ReadDir(1024)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(entries))
	for _, e := range entries {
		name := e.Name()
		if strings.HasPrefix(name, ".tmp-") {
			continue
		}
		if e.IsDir() {
			name += "/"
		}
		out = append(out, name)
	}
	sort.Strings(out)
	return out, nil
}

// kvStore provides mutex-protected atomic 0600 JSON key-value storage scoped
// strictly to <dataDir>/<fileName> (default "kv.json").
type kvStore struct {
	mu       sync.Mutex
	dataDir  string
	fileName string
}

func newKVStore(dataDir, fileName string) *kvStore {
	if strings.TrimSpace(fileName) == "" {
		fileName = "kv.json"
	}
	return &kvStore{dataDir: dataDir, fileName: fileName}
}

func (k *kvStore) loadLocked() (map[string]any, error) {
	data, err := readScopedFile(k.dataDir, k.fileName, defaultMaxKVFileBytes)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return map[string]any{}, nil
		}
		return nil, err
	}
	if len(strings.TrimSpace(string(data))) == 0 {
		return map[string]any{}, nil
	}
	var m map[string]any
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, fmt.Errorf("kv.json 解析失败: %w", err)
	}
	if m == nil {
		m = map[string]any{}
	}
	return m, nil
}

func (k *kvStore) saveLocked(m map[string]any) error {
	raw, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	return writeScopedFileAtomic(k.dataDir, k.fileName, raw, defaultMaxKVFileBytes)
}

func (k *kvStore) Get(key string) (any, bool, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	m, err := k.loadLocked()
	if err != nil {
		return nil, false, err
	}
	v, ok := m[key]
	return v, ok, nil
}

func (k *kvStore) Set(key string, val any) error {
	if strings.TrimSpace(key) == "" || len(key) > 128 {
		return errors.New("无效的键名")
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	m, err := k.loadLocked()
	if err != nil {
		return err
	}
	if len(m) >= 512 {
		if _, exists := m[key]; !exists {
			return errors.New("键值数量超过上限（512）")
		}
	}
	m[key] = val
	return k.saveLocked(m)
}

func (k *kvStore) Delete(key string) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	m, err := k.loadLocked()
	if err != nil {
		return err
	}
	if _, ok := m[key]; !ok {
		return nil
	}
	delete(m, key)
	return k.saveLocked(m)
}

func (k *kvStore) All() (map[string]any, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.loadLocked()
}

func resolveDataDir(override string) (string, error) {
	dir := strings.TrimSpace(override)
	if dir == "" {
		dir = strings.TrimSpace(os.Getenv("RPKG_DATA_DIR"))
	}
	if dir == "" {
		return "", errors.New("缺少 RPKG_DATA_DIR 环境变量")
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return "", err
	}
	return abs, nil
}
