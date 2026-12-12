package main

import (
	"fmt"
	"os"

	minisign "github.com/jedisct1/go-minisign"
)

// usage: interop verify <pubfile> <msgfile> <sigfile>  |  interop sign <skfile> <msgfile> <outsig>
func main() {
	switch os.Args[1] {
	case "verify":
		pkb, _ := os.ReadFile(os.Args[2])
		pk, err := minisign.DecodePublicKey(string(pkb))
		if err != nil { fmt.Println("pk:", err); os.Exit(2) }
		sigb, _ := os.ReadFile(os.Args[4])
		sig, err := minisign.DecodeSignature(string(sigb))
		if err != nil { fmt.Println("sig:", err); os.Exit(2) }
		ok, err := pk.VerifyFromFile(os.Args[3], sig)
		if !ok { fmt.Println("FAIL", err); os.Exit(1) }
		fmt.Println("OK")
	case "sign":
		skb, _ := os.ReadFile(os.Args[2])
		sk, err := minisign.DecodePrivateKey(string(skb))
		if err != nil { fmt.Println("sk:", err); os.Exit(2) }
		msg, _ := os.ReadFile(os.Args[3])
		sigv, err := sk.Sign(msg, minisign.SignOptions{TrustedComment: "timestamp:1765000000\tfile:go", Hashed: true})
		out := sigv.Encode()
		if err != nil { fmt.Println("sign:", err); os.Exit(2) }
		os.WriteFile(os.Args[4], out, 0o644)
		fmt.Println("SIGNED")
	}
}
