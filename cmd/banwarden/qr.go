package main

import "errors"

// A small QR code writer, for the one thing the web UI needs it for: the
// address that an authenticator app scans. It writes bytes with error
// correction level M (15 % of the code may be unreadable) in the sizes 1
// to 10, which is room for 213 bytes.

// qrVersion describes one size of the code at level M.
type qrVersion struct {
	ecPerBlock int   // error correction bytes of each block
	blocks     []int // data bytes of each block
	align      []int // centres of the alignment patterns
}

var qrVersions = [...]qrVersion{
	1:  {10, []int{16}, nil},
	2:  {16, []int{28}, []int{6, 18}},
	3:  {26, []int{44}, []int{6, 22}},
	4:  {18, []int{32, 32}, []int{6, 26}},
	5:  {24, []int{43, 43}, []int{6, 30}},
	6:  {16, []int{27, 27, 27, 27}, []int{6, 34}},
	7:  {18, []int{31, 31, 31, 31}, []int{6, 22, 38}},
	8:  {22, []int{38, 38, 39, 39}, []int{6, 24, 42}},
	9:  {22, []int{36, 36, 36, 37, 37}, []int{6, 26, 46}},
	10: {26, []int{43, 43, 43, 43, 44}, []int{6, 28, 50}},
}

func (v qrVersion) dataBytes() int {
	n := 0
	for _, b := range v.blocks {
		n += b
	}
	return n
}

// qrEncode returns the code as rows of modules, true = dark, without the
// light border that a reader needs around it.
func qrEncode(text string) ([][]bool, error) {
	for ver := 1; ver < len(qrVersions); ver++ {
		v := qrVersions[ver]
		countBits := 8
		if ver >= 10 {
			countBits = 16
		}
		if 4+countBits+8*len(text) > 8*v.dataBytes() {
			continue
		}
		return qrBuild(ver, qrCodewords(v, qrData(text, countBits, v.dataBytes()))), nil
	}
	return nil, errors.New("too long for a QR code")
}

// qrData packs the text with its header and fills up to n bytes.
func qrData(text string, countBits, n int) []byte {
	var out []byte
	var acc, bits uint
	put := func(v uint, w int) {
		acc, bits = acc<<w|v, bits+uint(w)
		for bits >= 8 {
			bits -= 8
			out = append(out, byte(acc>>bits))
		}
	}
	put(4, 4) // bytes follow
	put(uint(len(text)), countBits)
	for i := 0; i < len(text); i++ {
		put(uint(text[i]), 8)
	}
	if len(out) < n {
		put(0, 4) // the end mark; with the header it fills the last byte exactly
	}
	for pad := byte(0xEC); len(out) < n; pad ^= 0xEC ^ 0x11 {
		out = append(out, pad)
	}
	return out[:n]
}

// ---- error correction (Reed-Solomon over GF(256), polynomial 0x11D)

func gfMul(a, b byte) byte {
	var z int
	for i := 7; i >= 0; i-- {
		z = z<<1 ^ (z>>7)*0x11D
		z ^= int(b>>i&1) * int(a)
	}
	return byte(z)
}

// rsDivisor is the polynomial (x - 2^0)(x - 2^1)...(x - 2^(degree-1)),
// highest power first, without its leading 1.
func rsDivisor(degree int) []byte {
	d := make([]byte, degree)
	d[degree-1] = 1
	root := byte(1)
	for i := 0; i < degree; i++ {
		for j := range d {
			d[j] = gfMul(d[j], root)
			if j+1 < degree {
				d[j] ^= d[j+1]
			}
		}
		root = gfMul(root, 2)
	}
	return d
}

func rsRemainder(data, divisor []byte) []byte {
	rem := make([]byte, len(divisor))
	for _, b := range data {
		f := b ^ rem[0]
		copy(rem, rem[1:])
		rem[len(rem)-1] = 0
		for i, d := range divisor {
			rem[i] ^= gfMul(d, f)
		}
	}
	return rem
}

// qrCodewords splits the data into blocks, adds the error correction of
// each and interleaves them, as they are written into the code.
func qrCodewords(v qrVersion, data []byte) []byte {
	divisor := rsDivisor(v.ecPerBlock)
	var blocks, ecs [][]byte
	longest := 0
	for _, n := range v.blocks {
		blocks = append(blocks, data[:n])
		ecs = append(ecs, rsRemainder(data[:n], divisor))
		data = data[n:]
		longest = max(longest, n)
	}
	var out []byte
	for i := 0; i < longest; i++ {
		for _, b := range blocks {
			if i < len(b) {
				out = append(out, b[i])
			}
		}
	}
	for i := 0; i < v.ecPerBlock; i++ {
		for _, e := range ecs {
			out = append(out, e[i])
		}
	}
	return out
}

// ---- drawing

type qrGrid struct {
	size  int
	dark  [][]bool
	fixed [][]bool // modules that are not data: patterns, format, version
}

func (g *qrGrid) set(x, y int, dark bool) {
	g.dark[y][x], g.fixed[y][x] = dark, true
}

func qrBuild(ver int, codewords []byte) [][]bool {
	size := ver*4 + 17
	g := &qrGrid{size: size, dark: make([][]bool, size), fixed: make([][]bool, size)}
	for i := range g.dark {
		g.dark[i], g.fixed[i] = make([]bool, size), make([]bool, size)
	}
	// timing lines
	for i := 0; i < size; i++ {
		g.set(6, i, i%2 == 0)
		g.set(i, 6, i%2 == 0)
	}
	// the three corner patterns with their light frame
	for _, c := range [][2]int{{3, 3}, {size - 4, 3}, {3, size - 4}} {
		for dy := -4; dy <= 4; dy++ {
			for dx := -4; dx <= 4; dx++ {
				x, y := c[0]+dx, c[1]+dy
				if x < 0 || x >= size || y < 0 || y >= size {
					continue
				}
				d := max(abs(dx), abs(dy))
				g.set(x, y, d != 2 && d != 4)
			}
		}
	}
	// the small alignment patterns, not where a corner pattern is
	al := qrVersions[ver].align
	for i, cy := range al {
		for j, cx := range al {
			if (i == 0 && j == 0) || (i == 0 && j == len(al)-1) || (i == len(al)-1 && j == 0) {
				continue
			}
			for dy := -2; dy <= 2; dy++ {
				for dx := -2; dx <= 2; dx++ {
					g.set(cx+dx, cy+dy, max(abs(dx), abs(dy)) != 1)
				}
			}
		}
	}
	g.drawFormat(0) // keeps the places free
	g.drawVersion(ver)

	// the data, in a zigzag of two columns from the bottom right
	i := 0
	for right := size - 1; right >= 1; right -= 2 {
		if right == 6 {
			right = 5
		}
		for vert := 0; vert < size; vert++ {
			for j := 0; j < 2; j++ {
				x, y := right-j, vert
				if (right+1)&2 == 0 {
					y = size - 1 - vert
				}
				if !g.fixed[y][x] && i < len(codewords)*8 {
					g.dark[y][x] = codewords[i>>3]>>(7-i&7)&1 == 1
					i++
				}
			}
		}
	}

	// the mask that gives the pattern a reader finds easiest
	best, bestPenalty := 0, -1
	for m := 0; m < 8; m++ {
		g.mask(m)
		g.drawFormat(m)
		if p := g.penalty(); bestPenalty < 0 || p < bestPenalty {
			best, bestPenalty = m, p
		}
		g.mask(m) // undo
	}
	g.mask(best)
	g.drawFormat(best)
	return g.dark
}

func abs(a int) int {
	if a < 0 {
		return -a
	}
	return a
}

// drawFormat writes the 15 bits that name the error correction level (M)
// and the mask, twice.
func (g *qrGrid) drawFormat(mask int) {
	data := 0<<3 | mask // level M is 00
	rem := data
	for i := 0; i < 10; i++ {
		rem = rem<<1 ^ (rem>>9)*0x537
	}
	bits := (data<<10 | rem) ^ 0x5412
	bit := func(i int) bool { return bits>>i&1 == 1 }
	for i := 0; i <= 5; i++ {
		g.set(8, i, bit(i))
	}
	g.set(8, 7, bit(6))
	g.set(8, 8, bit(7))
	g.set(7, 8, bit(8))
	for i := 9; i < 15; i++ {
		g.set(14-i, 8, bit(i))
	}
	for i := 0; i < 8; i++ {
		g.set(g.size-1-i, 8, bit(i))
	}
	for i := 8; i < 15; i++ {
		g.set(8, g.size-15+i, bit(i))
	}
	g.set(8, g.size-8, true)
}

// drawVersion writes the size of the code into it, from size 7 on.
func (g *qrGrid) drawVersion(ver int) {
	if ver < 7 {
		return
	}
	rem := ver
	for i := 0; i < 12; i++ {
		rem = rem<<1 ^ (rem>>11)*0x1F25
	}
	bits := ver<<12 | rem
	for i := 0; i < 18; i++ {
		a, b := g.size-11+i%3, i/3
		g.set(a, b, bits>>i&1 == 1)
		g.set(b, a, bits>>i&1 == 1)
	}
}

// mask flips the data modules of one of the eight patterns. Doing it
// twice gives the first state again.
func (g *qrGrid) mask(m int) {
	for y := 0; y < g.size; y++ {
		for x := 0; x < g.size; x++ {
			if g.fixed[y][x] {
				continue
			}
			var flip bool
			switch m {
			case 0:
				flip = (x+y)%2 == 0
			case 1:
				flip = y%2 == 0
			case 2:
				flip = x%3 == 0
			case 3:
				flip = (x+y)%3 == 0
			case 4:
				flip = (x/3+y/2)%2 == 0
			case 5:
				flip = x*y%2+x*y%3 == 0
			case 6:
				flip = (x*y%2+x*y%3)%2 == 0
			case 7:
				flip = ((x+y)%2+x*y%3)%2 == 0
			}
			if flip {
				g.dark[y][x] = !g.dark[y][x]
			}
		}
	}
}

// penalty rates a masked code with the four rules of the standard: long
// runs, blocks, shapes that look like a corner pattern, and an uneven
// share of dark modules. Lower is better.
func (g *qrGrid) penalty() int {
	p, n := 0, g.size
	at := func(a, b int, rows bool) bool {
		if rows {
			return g.dark[a][b]
		}
		return g.dark[b][a]
	}
	for _, rows := range []bool{true, false} {
		for a := 0; a < n; a++ {
			run, window := 1, 0
			for b := 0; b < n; b++ {
				if b > 0 {
					if at(a, b, rows) == at(a, b-1, rows) {
						run++
					} else {
						run = 1
					}
					if run == 5 {
						p += 3
					} else if run > 5 {
						p++
					}
				}
				// the last 11 modules: dark-light-3 dark-light-dark with 4 light on one side
				window = window<<1&0x7FF | b2i(at(a, b, rows))
				if b >= 10 && (window == 0b10111010000 || window == 0b00001011101) {
					p += 40
				}
			}
		}
	}
	dark := 0
	for y := 0; y < n; y++ {
		for x := 0; x < n; x++ {
			if g.dark[y][x] {
				dark++
			}
			if x+1 < n && y+1 < n && g.dark[y][x] == g.dark[y][x+1] && g.dark[y][x] == g.dark[y+1][x] && g.dark[y][x] == g.dark[y+1][x+1] {
				p += 3
			}
		}
	}
	total := n * n
	k := (abs(dark*20-total*10)+total-1)/total - 1
	return p + max(k, 0)*10
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

// qrRows gives the code as one string of 0 and 1 per row, for the page to draw.
func qrRows(text string) ([]string, error) {
	m, err := qrEncode(text)
	if err != nil {
		return nil, err
	}
	rows := make([]string, len(m))
	for y, row := range m {
		b := make([]byte, len(row))
		for x, d := range row {
			b[x] = '0' + byte(b2i(d))
		}
		rows[y] = string(b)
	}
	return rows, nil
}
