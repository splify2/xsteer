module github.com/splify2/xsteer

go 1.25.0

require (
	github.com/Microsoft/go-winio v0.6.2
	github.com/letsencrypt/pebble/v2 v2.10.3
	github.com/lxn/win v0.0.0-20210218163916-a377121e959e
	github.com/makiuchi-d/gozxing v0.1.1
	github.com/mholt/acmez/v3 v3.1.4
	github.com/miekg/dns v1.1.62
	github.com/sagernet/gvisor v0.0.0-20260727.0-sing-box-mod.3
	github.com/sagernet/quic-go v0.61.0-sing-box-mod.6
	github.com/sagernet/sing-quic v0.7.1
	github.com/skip2/go-qrcode v0.0.0-20200617195104-da1b6568686e
	github.com/tailscale/wf v0.0.0-20240214030419-6fbb0a674ee6
	github.com/wailsapp/go-webview2 v1.0.23
	golang.org/x/crypto v0.55.0
	golang.org/x/net v0.57.0
	golang.org/x/sys v0.47.0
	golang.org/x/time v0.15.0
	golang.zx2c4.com/wintun v0.0.0-20230126152724-0fa3db229ce2
	golang.zx2c4.com/wireguard/windows v1.0.1
)

require (
	github.com/BurntSushi/toml v0.4.1 // indirect
	github.com/andybalholm/brotli v1.0.6 // indirect
	github.com/go-jose/go-jose/v4 v4.1.8 // indirect
	github.com/google/btree v1.1.2 // indirect
	github.com/jchv/go-winloader v0.0.0-20210711035445-715c2860da7e // indirect
	github.com/klauspost/compress v1.17.9 // indirect
	github.com/letsencrypt/challtestsrv v1.4.2 // indirect
	github.com/metacubex/utls v1.8.7 // indirect
	github.com/sagernet/sing v0.9.0-beta.4 // indirect
	go4.org/netipx v0.0.0-20220725152314-7e7bdc8411bf // indirect
	golang.org/x/exp v0.0.0-20250911091902-df9299821621 // indirect
	golang.org/x/exp/typeparams v0.0.0-20220218215828-6cf2b201936e // indirect
	golang.org/x/mod v0.38.0 // indirect
	golang.org/x/sync v0.22.0 // indirect
	golang.org/x/text v0.41.0 // indirect
	golang.org/x/tools v0.48.0 // indirect
	golang.org/x/xerrors v0.0.0-20200804184101-5ec99f83aff1 // indirect
	honnef.co/go/tools v0.3.2 // indirect
)

replace github.com/sagernet/quic-go => ./third_party/quic-go
