package saasruntime

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"image"
	"image/color"
	"image/draw"
	"image/png"
	"math/big"
)

// Captcha answers are generated per visitor in Go and only their token-salted
// hash is stored. This does not need a font installation or a PHP extension.
func newFormCaptcha() (string, string, error) {
	answer := ""
	for range 4 {
		n, e := rand.Int(rand.Reader, big.NewInt(10))
		if e != nil {
			return "", "", e
		}
		answer += string(rune('0' + n.Int64()))
	}
	img := image.NewRGBA(image.Rect(0, 0, 150, 48))
	draw.Draw(img, img.Bounds(), image.NewUniform(color.RGBA{245, 248, 252, 255}), image.Point{}, draw.Src)
	masks := [10]byte{0x3f, 0x06, 0x5b, 0x4f, 0x66, 0x6d, 0x7d, 0x07, 0x7f, 0x6f}
	segments := [7]image.Rectangle{image.Rect(3, 0, 17, 3), image.Rect(17, 3, 20, 17), image.Rect(17, 20, 20, 34), image.Rect(3, 34, 17, 37), image.Rect(0, 20, 3, 34), image.Rect(0, 3, 3, 17), image.Rect(3, 17, 17, 20)}
	noise := make([]byte, 300)
	if _, e := rand.Read(noise); e != nil {
		return "", "", e
	}
	startX := (img.Bounds().Dx() - ((len(answer)-1)*28 + 20)) / 2
	for i, c := range answer {
		offset := image.Pt(startX+i*28, 4+int(noise[i]%4))
		for s, rect := range segments {
			if masks[c-'0']&(1<<s) != 0 {
				draw.Draw(img, rect.Add(offset), image.NewUniform(color.RGBA{35 + noise[10+i]%70, 55 + noise[20+i]%70, 100 + noise[30+i]%70, 255}), image.Point{}, draw.Src)
			}
		}
	}
	for i := 40; i+1 < len(noise); i += 2 {
		img.Set(int(noise[i])%150, int(noise[i+1])%48, color.RGBA{130, 150, 170, 255})
	}
	var out bytes.Buffer
	if e := png.Encode(&out, img); e != nil {
		return "", "", e
	}
	return answer, "data:image/png;base64," + base64.StdEncoding.EncodeToString(out.Bytes()), nil
}
