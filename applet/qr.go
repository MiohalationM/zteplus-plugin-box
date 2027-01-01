package applet

import (
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// Pure-Go ISO/IEC 18004 QR Code encoder for Byte mode, Error Correction Level L,
// Versions 1..10 (up to 271 bytes). Zero third-party dependencies.

type qrVersionSpec struct {
	version       int
	size          int
	totalCodeword int
	dataBytes     int
	ecPerBlock    int
	g1Blocks      int
	g1Data        int
	g2Blocks      int
	g2Data        int
	alignCenters  []int
	remBits       int
}

func (s qrVersionSpec) countBits() int {
	if s.version >= 10 {
		return 16
	}
	return 8
}

func (s qrVersionSpec) maxBytePayload() int {
	return (s.dataBytes*8 - 4 - s.countBits()) / 8
}

var qrVersionsL = []qrVersionSpec{
	{version: 1, size: 21, totalCodeword: 26, dataBytes: 19, ecPerBlock: 7, g1Blocks: 1, g1Data: 19, alignCenters: nil, remBits: 0},
	{version: 2, size: 25, totalCodeword: 44, dataBytes: 34, ecPerBlock: 10, g1Blocks: 1, g1Data: 34, alignCenters: []int{6, 18}, remBits: 7},
	{version: 3, size: 29, totalCodeword: 70, dataBytes: 55, ecPerBlock: 15, g1Blocks: 1, g1Data: 55, alignCenters: []int{6, 22}, remBits: 7},
	{version: 4, size: 33, totalCodeword: 100, dataBytes: 80, ecPerBlock: 20, g1Blocks: 1, g1Data: 80, alignCenters: []int{6, 26}, remBits: 7},
	{version: 5, size: 37, totalCodeword: 134, dataBytes: 108, ecPerBlock: 26, g1Blocks: 1, g1Data: 108, alignCenters: []int{6, 30}, remBits: 7},
	{version: 6, size: 41, totalCodeword: 172, dataBytes: 136, ecPerBlock: 18, g1Blocks: 2, g1Data: 68, alignCenters: []int{6, 34}, remBits: 7},
	{version: 7, size: 45, totalCodeword: 196, dataBytes: 156, ecPerBlock: 20, g1Blocks: 2, g1Data: 78, alignCenters: []int{6, 22, 38}, remBits: 0},
	{version: 8, size: 49, totalCodeword: 242, dataBytes: 194, ecPerBlock: 24, g1Blocks: 2, g1Data: 97, alignCenters: []int{6, 24, 42}, remBits: 0},
	{version: 9, size: 53, totalCodeword: 292, dataBytes: 232, ecPerBlock: 30, g1Blocks: 2, g1Data: 116, alignCenters: []int{6, 26, 46}, remBits: 0},
	{version: 10, size: 57, totalCodeword: 346, dataBytes: 274, ecPerBlock: 18, g1Blocks: 2, g1Data: 68, g2Blocks: 2, g2Data: 69, alignCenters: []int{6, 28, 50}, remBits: 0},
}

// qrMatrix represents an encoded QR symbol stored in a contiguous row-major grid.
type qrMatrix struct {
	version int
	size    int
	mask    int
	grid    []bool
}

func (m qrMatrix) at(row, col int) bool {
	return m.grid[row*m.size+col]
}

func gfMul(x, y byte) byte {
	var r byte
	for i := 7; i >= 0; i-- {
		if r&0x80 != 0 {
			r = (r << 1) ^ 0x1d // x^8 + x^4 + x^3 + x^2 + 1 (0x11d)
		} else {
			r <<= 1
		}
		if (y>>uint(i))&1 != 0 {
			r ^= x
		}
	}
	return r
}

func rsGeneratorPoly(degree int) []byte {
	gen := make([]byte, degree)
	gen[degree-1] = 1
	var root byte = 1
	for i := 0; i < degree; i++ {
		for j := 0; j < degree; j++ {
			gen[j] = gfMul(gen[j], root)
			if j+1 < degree {
				gen[j] ^= gen[j+1]
			}
		}
		root = gfMul(root, 0x02)
	}
	return gen
}

func rsComputeRemainder(data, gen []byte) []byte {
	ecLen := len(gen)
	rem := make([]byte, ecLen)
	for _, b := range data {
		factor := b ^ rem[0]
		copy(rem, rem[1:])
		rem[ecLen-1] = 0
		for i, g := range gen {
			rem[i] ^= gfMul(g, factor)
		}
	}
	return rem
}

func bchFormatBits(ecLevelBits, mask int) int {
	data := (ecLevelBits << 3) | (mask & 0x7)
	rem := data
	for i := 0; i < 10; i++ {
		rem = (rem << 1) ^ ((rem >> 9) * 0x537)
	}
	return ((data << 10) | rem) ^ 0x5412
}

// bchVersionBits returns the 18-bit BCH(18,6) version information codeword
// (generator polynomial 0x1F25) for QR versions >= 7.
func bchVersionBits(version int) int {
	rem := version
	for i := 0; i < 12; i++ {
		rem = (rem << 1) ^ ((rem >> 11) * 0x1F25)
	}
	return (version << 12) | rem
}

func selectQRVersion(dataLen int) (qrVersionSpec, error) {
	if dataLen <= 0 {
		return qrVersionSpec{}, errors.New("QR content is empty")
	}
	for _, spec := range qrVersionsL {
		if dataLen <= spec.maxBytePayload() {
			return spec, nil
		}
	}
	return qrVersionSpec{}, fmt.Errorf("QR content too long (%d bytes, max 271 bytes for V1-V10 Level L)", dataLen)
}

func buildDataCodewords(payload []byte, spec qrVersionSpec) []byte {
	cw := make([]byte, 0, spec.dataBytes)
	var cur byte
	nbits := 0
	putBits := func(val, length int) {
		for i := length - 1; i >= 0; i-- {
			cur = (cur << 1) | byte((val>>uint(i))&1)
			nbits++
			if nbits == 8 {
				cw = append(cw, cur)
				cur = 0
				nbits = 0
			}
		}
	}
	putBits(0b0100, 4) // Byte mode indicator
	putBits(len(payload), spec.countBits())
	for _, b := range payload {
		putBits(int(b), 8)
	}
	usedBits := len(cw)*8 + nbits
	capBits := spec.dataBytes * 8
	term := capBits - usedBits
	if term > 4 {
		term = 4
	}
	putBits(0, term)
	if nbits != 0 {
		putBits(0, 8-nbits)
	}
	padBytes := [2]byte{0xEC, 0x11}
	for i := 0; len(cw) < spec.dataBytes; i++ {
		cw = append(cw, padBytes[i%2])
	}
	return cw
}

func interleaveWithECC(dataCW []byte, spec qrVersionSpec) []byte {
	totalBlocks := spec.g1Blocks + spec.g2Blocks
	blocks := make([][]byte, 0, totalBlocks)
	ecs := make([][]byte, 0, totalBlocks)
	gen := rsGeneratorPoly(spec.ecPerBlock)
	offset := 0
	for i := 0; i < spec.g1Blocks; i++ {
		blk := dataCW[offset : offset+spec.g1Data]
		offset += spec.g1Data
		blocks = append(blocks, blk)
		ecs = append(ecs, rsComputeRemainder(blk, gen))
	}
	for i := 0; i < spec.g2Blocks; i++ {
		blk := dataCW[offset : offset+spec.g2Data]
		offset += spec.g2Data
		blocks = append(blocks, blk)
		ecs = append(ecs, rsComputeRemainder(blk, gen))
	}

	maxData := spec.g1Data
	if spec.g2Blocks > 0 && spec.g2Data > maxData {
		maxData = spec.g2Data
	}
	out := make([]byte, 0, spec.totalCodeword)
	for i := 0; i < maxData; i++ {
		for b := 0; b < totalBlocks; b++ {
			if i < len(blocks[b]) {
				out = append(out, blocks[b][i])
			}
		}
	}
	for i := 0; i < spec.ecPerBlock; i++ {
		for b := 0; b < totalBlocks; b++ {
			out = append(out, ecs[b][i])
		}
	}
	return out
}

func setFuncFlat(mod, isFunc []bool, size, row, col int, dark bool) {
	if row < 0 || col < 0 || row >= size || col >= size {
		return
	}
	idx := row*size + col
	mod[idx] = dark
	if isFunc != nil {
		isFunc[idx] = true
	}
}

func drawFinderFlat(mod, isFunc []bool, size, topRow, leftCol int) {
	for dr := -1; dr <= 7; dr++ {
		for dc := -1; dc <= 7; dc++ {
			r, c := topRow+dr, leftCol+dc
			if r < 0 || c < 0 || r >= size || c >= size {
				continue
			}
			inOuter := dr >= 0 && dr <= 6 && dc >= 0 && dc <= 6
			dark := false
			if inOuter {
				if dr == 0 || dr == 6 || dc == 0 || dc == 6 {
					dark = true
				} else if dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4 {
					dark = true
				}
			}
			setFuncFlat(mod, isFunc, size, r, c, dark)
		}
	}
}

func drawAlignmentFlat(mod, isFunc []bool, size, centerRow, centerCol int) {
	for dr := -2; dr <= 2; dr++ {
		for dc := -2; dc <= 2; dc++ {
			dist := absInt(dr)
			if dcAbs := absInt(dc); dcAbs > dist {
				dist = dcAbs
			}
			setFuncFlat(mod, isFunc, size, centerRow+dr, centerCol+dc, dist != 1)
		}
	}
}

func drawFormatBitsFlat(mod, isFunc []bool, size, mask int) {
	// Level L indicator in ISO/IEC 18004 format string is 0b01.
	bits := bchFormatBits(0b01, mask)
	bit := func(pos int) bool {
		return ((bits >> uint(pos)) & 1) != 0
	}
	// Copy 1 (around top-left finder): MSB bit 14 at (8,0) down to LSB bit 0 at (0,8).
	for i := 0; i <= 5; i++ {
		setFuncFlat(mod, isFunc, size, i, 8, bit(i))
	}
	setFuncFlat(mod, isFunc, size, 7, 8, bit(6))
	setFuncFlat(mod, isFunc, size, 8, 8, bit(7))
	setFuncFlat(mod, isFunc, size, 8, 7, bit(8))
	for i := 9; i < 15; i++ {
		setFuncFlat(mod, isFunc, size, 8, 14-i, bit(i))
	}
	// Copy 2 (split between bottom-left and top-right).
	for i := 0; i < 8; i++ {
		setFuncFlat(mod, isFunc, size, 8, size-1-i, bit(i))
	}
	for i := 8; i < 15; i++ {
		setFuncFlat(mod, isFunc, size, size-15+i, 8, bit(i))
	}
	// Fixed dark module.
	setFuncFlat(mod, isFunc, size, size-8, 8, true)
}

func drawVersionBitsFlat(mod, isFunc []bool, size, version int) {
	if version < 7 {
		return
	}
	bits := bchVersionBits(version)
	for i := 0; i < 18; i++ {
		dark := ((bits >> uint(i)) & 1) != 0
		a := size - 11 + i%3
		b := i / 3
		// Bottom-left 3x6 block (rows size-11..size-9, cols 0..5).
		setFuncFlat(mod, isFunc, size, a, b, dark)
		// Top-right 6x3 block (rows 0..5, cols size-11..size-9).
		setFuncFlat(mod, isFunc, size, b, a, dark)
	}
}

func maskBit(mask, row, col int) bool {
	switch mask {
	case 0:
		return (row+col)%2 == 0
	case 1:
		return row%2 == 0
	case 2:
		return col%3 == 0
	case 3:
		return (row+col)%3 == 0
	case 4:
		return (row/2+col/3)%2 == 0
	case 5:
		return (row*col)%2+(row*col)%3 == 0
	case 6:
		return ((row*col)%2+(row*col)%3)%2 == 0
	case 7:
		return ((row+col)%2+(row*col)%3)%2 == 0
	default:
		return false
	}
}

var (
	qrPenaltyPat1 = [11]bool{true, false, true, true, true, false, true, false, false, false, false}
	qrPenaltyPat2 = [11]bool{false, false, false, false, true, false, true, true, true, false, true}
)

func penaltyScoreFlat(mod []bool, n int) int {
	score := 0

	// Rule 1: runs of 5+ same color in rows and columns.
	for r := 0; r < n; r++ {
		rowOff := r * n
		runColor := mod[rowOff]
		runLen := 1
		for c := 1; c < n; c++ {
			v := mod[rowOff+c]
			if v == runColor {
				runLen++
				if runLen == 5 {
					score += 3
				} else if runLen > 5 {
					score++
				}
			} else {
				runColor = v
				runLen = 1
			}
		}
	}
	for c := 0; c < n; c++ {
		runColor := mod[c]
		runLen := 1
		for r := 1; r < n; r++ {
			v := mod[r*n+c]
			if v == runColor {
				runLen++
				if runLen == 5 {
					score += 3
				} else if runLen > 5 {
					score++
				}
			} else {
				runColor = v
				runLen = 1
			}
		}
	}

	// Rule 2: 2x2 solid blocks.
	for r := 0; r < n-1; r++ {
		rowOff := r * n
		nextOff := rowOff + n
		for c := 0; c < n-1; c++ {
			v := mod[rowOff+c]
			if mod[rowOff+c+1] == v && mod[nextOff+c] == v && mod[nextOff+c+1] == v {
				score += 3
			}
		}
	}

	// Rule 3: finder-like 1:1:3:1:1 patterns with 4 light modules on either side.
	for r := 0; r < n; r++ {
		rowOff := r * n
		for c := 0; c <= n-11; c++ {
			m1, m2 := true, true
			for k := 0; k < 11; k++ {
				v := mod[rowOff+c+k]
				if v != qrPenaltyPat1[k] {
					m1 = false
				}
				if v != qrPenaltyPat2[k] {
					m2 = false
				}
				if !m1 && !m2 {
					break
				}
			}
			if m1 || m2 {
				score += 40
			}
		}
	}
	for c := 0; c < n; c++ {
		for r := 0; r <= n-11; r++ {
			m1, m2 := true, true
			for k := 0; k < 11; k++ {
				v := mod[(r+k)*n+c]
				if v != qrPenaltyPat1[k] {
					m1 = false
				}
				if v != qrPenaltyPat2[k] {
					m2 = false
				}
				if !m1 && !m2 {
					break
				}
			}
			if m1 || m2 {
				score += 40
			}
		}
	}

	// Rule 4: dark module ratio balance.
	dark := 0
	for _, v := range mod {
		if v {
			dark++
		}
	}
	total := n * n
	k := (absInt(dark*20-total*10) + total - 1) / total
	if k > 0 {
		score += (k - 1) * 10
	}
	return score
}

func absInt(x int) int {
	if x < 0 {
		return -x
	}
	return x
}

func encodeQR(text string) (qrMatrix, error) {
	payload := []byte(text)
	spec, err := selectQRVersion(len(payload))
	if err != nil {
		return qrMatrix{}, err
	}
	dataCW := buildDataCodewords(payload, spec)
	allCW := interleaveWithECC(dataCW, spec)

	n := spec.size
	gridLen := n * n
	base := make([]bool, gridLen)
	isFunc := make([]bool, gridLen)

	// Timing patterns.
	for i := 0; i < n; i++ {
		setFuncFlat(base, isFunc, n, 6, i, i%2 == 0)
		setFuncFlat(base, isFunc, n, i, 6, i%2 == 0)
	}
	// Finders + separators.
	drawFinderFlat(base, isFunc, n, 0, 0)
	drawFinderFlat(base, isFunc, n, 0, n-7)
	drawFinderFlat(base, isFunc, n, n-7, 0)
	// Alignment patterns (skipping finder overlaps).
	numAlign := len(spec.alignCenters)
	for i := 0; i < numAlign; i++ {
		for j := 0; j < numAlign; j++ {
			if (i == 0 && j == 0) || (i == 0 && j == numAlign-1) || (i == numAlign-1 && j == 0) {
				continue
			}
			drawAlignmentFlat(base, isFunc, n, spec.alignCenters[i], spec.alignCenters[j])
		}
	}
	// Reserve format info and (for V7+) version info modules before placing data.
	drawFormatBitsFlat(base, isFunc, n, 0)
	drawVersionBitsFlat(base, isFunc, n, spec.version)

	// Place codeword bits in zigzag columns (right to left, skipping vertical timing col 6).
	totalBits := len(allCW) * 8
	bitIdx := 0
	for right := n - 1; right >= 1; right -= 2 {
		if right == 6 {
			right = 5
		}
		upward := ((right + 1) & 2) == 0
		for vert := 0; vert < n; vert++ {
			row := vert
			if upward {
				row = n - 1 - vert
			}
			rowOff := row * n
			for j := 0; j < 2; j++ {
				col := right - j
				idx := rowOff + col
				if !isFunc[idx] && bitIdx < totalBits {
					dark := ((allCW[bitIdx>>3] >> uint(7-(bitIdx&7))) & 1) != 0
					base[idx] = dark
					bitIdx++
				}
			}
		}
	}

	bestMask := 0
	bestScore := 1 << 30
	cand := make([]bool, gridLen)
	best := make([]bool, gridLen)
	for mask := 0; mask < 8; mask++ {
		copy(cand, base)
		for r := 0; r < n; r++ {
			rowOff := r * n
			for c := 0; c < n; c++ {
				idx := rowOff + c
				if !isFunc[idx] && maskBit(mask, r, c) {
					cand[idx] = !cand[idx]
				}
			}
		}
		drawFormatBitsFlat(cand, nil, n, mask)
		sc := penaltyScoreFlat(cand, n)
		if sc < bestScore {
			bestScore = sc
			bestMask = mask
			best, cand = cand, best
		}
	}
	return qrMatrix{
		version: spec.version,
		size:    n,
		mask:    bestMask,
		grid:    best,
	}, nil
}

// renderQRSVG renders text as an ISO/IEC 18004 QR SVG document (4-module quiet zone).
func renderQRSVG(text string) (string, error) {
	m, err := encodeQR(text)
	if err != nil {
		return "", err
	}
	const border = 4
	vb := m.size + border*2
	var svg strings.Builder
	svg.Grow(220 + m.size*m.size*8)

	var numBuf [16]byte
	writeInt := func(v int) {
		b := strconv.AppendInt(numBuf[:0], int64(v), 10)
		svg.Write(b)
	}

	svg.WriteString(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 `)
	writeInt(vb)
	svg.WriteByte(' ')
	writeInt(vb)
	svg.WriteString(`" shape-rendering="crispEdges" role="img" aria-label="QR Code"><rect width="`)
	writeInt(vb)
	svg.WriteString(`" height="`)
	writeInt(vb)
	svg.WriteString(`" fill="#ffffff"/><path d="`)

	for r := 0; r < m.size; r++ {
		rowOff := r * m.size
		ry := r + border
		for c := 0; c < m.size; c++ {
			if m.grid[rowOff+c] {
				svg.WriteByte('M')
				writeInt(c + border)
				svg.WriteByte(',')
				writeInt(ry)
				svg.WriteString("h1v1h-1z")
			}
		}
	}
	svg.WriteString(`" fill="#111214"/></svg>`)
	return svg.String(), nil
}

// qrDataURI returns a CSP-safe data:image/svg+xml;base64,... URI for text.
func qrDataURI(text string) (string, error) {
	svg, err := renderQRSVG(text)
	if err != nil {
		return "", err
	}
	return "data:image/svg+xml;base64," + base64.StdEncoding.EncodeToString([]byte(svg)), nil
}
