// Локальный клиент для contrib/test-node-container.sh. Получает отпечаток и пароль только через stdin.
package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"fmt"
	"image/png"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"
)

func must(ok bool, where string) {
	if !ok {
		fmt.Fprintln(os.Stderr, "Ошибка проверки", where)
		os.Exit(1)
	}
}
func find(page, re string) string {
	m := regexp.MustCompile(re).FindStringSubmatch(page)
	must(len(m) == 2, "элемент панели "+re)
	return m[1]
}
func main() {
	var pin, password string
	_, e := fmt.Fscan(os.Stdin, &pin, &password)
	must(e == nil && len(pin) == 64 && len(password) == 24, "ввод пароля и отпечатка")
	jar, _ := cookiejar.New(nil)
	tlsConf := &tls.Config{MinVersion: tls.VersionTLS13, InsecureSkipVerify: true, VerifyConnection: func(c tls.ConnectionState) error {
		if len(c.PeerCertificates) == 0 || fmt.Sprintf("%x", sha256.Sum256(c.PeerCertificates[0].Raw)) != pin {
			return errors.New("отпечаток")
		}
		return nil
	}}
	client := http.Client{Timeout: 12 * time.Second, Jar: jar, Transport: &http.Transport{TLSClientConfig: tlsConf}}
	request := func(form url.Values) string {
		var resp *http.Response
		var err error
		if form == nil {
			resp, err = client.Get("https://127.0.0.1/")
		} else {
			resp, err = client.PostForm("https://127.0.0.1/", form)
		}
		must(err == nil, "соединение")
		defer resp.Body.Close()
		must(resp.StatusCode == 200, "HTTP "+resp.Status)
		body, e := io.ReadAll(resp.Body)
		must(e == nil && bytes.Contains(body, []byte("</html>")), "шаблон")
		return string(body)
	}
	csrf := func(s string) string { return find(s, `name="csrf" value="([^"]+)"`) }
	page := request(url.Values{"csrf": {csrf(request(nil))}, "op": {"login"}, "password": {password}})
	must(strings.Contains(page, `<section id="nodes" class="tab">`), "вход")
	if len(os.Args) > 1 && os.Args[1] == "join" {
		page = request(url.Values{"op": {"issue"}, "csrf": {csrf(page)}, "label": {"Реплика"}, "role": {"join"}, "days": {"2"}, "limit": {"1"}})
		fmt.Println(find(page, `<textarea readonly[^>]*>([^<]+)</textarea>`))
		return
	}
	code := "238617452"
	page = request(url.Values{"op": {"issue"}, "csrf": {csrf(page)}, "label": {"Орбита"}, "role": {"device"}, "days": {"2"}, "limit": {"3"}, "rights": {"1", "2"}, "pin": {code}})
	link := find(page, `<textarea readonly[^>]*>([^<]+)</textarea>`)
	tokenID := find(page, `<tr><td>Орбита</td>[^\n]*?name="id" type="hidden" value="([a-f0-9]+)"`)
	must(len(link) == 606 && strings.HasPrefix(link, "xs2://2/") && strings.Contains(page, "data:image/png;base64,"), "QR приглашения")
	fmt.Println("Вход в панель, закрепление сертификата, выпуск приглашения с PIN и QR прошли")
	run := func(success bool, body string, args ...string) string {
		cmd := exec.Command("/probe/xsteer", args...)
		cmd.Stdin = strings.NewReader(body)
		cmd.Env = append(os.Environ(), "XSTEER_PIN="+code)
		var out bytes.Buffer
		cmd.Stdout = &out
		e := cmd.Run()
		must((e == nil) == success, "CLI "+args[0])
		return strings.TrimSpace(out.String())
	}
	run(true, link, "bootstrap", "/tmp/one.conf")
	second := run(true, "", "link", "/tmp/one.conf", "--qr", "/tmp/device.png")
	must(len(second) == 2824 && strings.HasPrefix(second, "xs2://2/"), "экспорт")
	raw, e := os.ReadFile("/tmp/device.png")
	must(e == nil, "файл QR")
	_, e = png.Decode(bytes.NewReader(raw))
	must(e == nil, "изображение QR")
	run(true, second, "bootstrap", "/tmp/two.conf")
	run(true, "", "revocations", "/tmp/two.conf", "/tmp/list.conf")
	fmt.Println("Go CLI принял приглашение, перенёс профиль с PIN, записал PNG и подключился по xlink")
	page = request(url.Values{"op": {"revoke"}, "csrf": {csrf(page)}, "id": {tokenID}})
	must(strings.Contains(page, "Доступ закрыт"), "статус отзыва")
	run(false, link, "bootstrap", "/tmp/three.conf")
	run(false, "", "revocations", "/tmp/one.conf", "/tmp/banned.conf")
	fmt.Println("После отзыва отклонены и повторная регистрация, и вход по выданному профилю")
}
