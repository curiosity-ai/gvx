package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"
)

// netOp runs one network operation of the fs command against addr
// (host:port) and prints its result:
//
//	tcpdial  sends text, half-closes, and prints the reply
//	udpdial  sends text until a reply comes and prints it
//	httpget  GETs the path text and prints the status, length, and digest
func netOp(kind, addr, text string) error {
	deadline := time.Now().Add(20 * time.Second)
	for {
		err := netOpOnce(kind, addr, text)
		if err == nil || time.Now().After(deadline) {
			return err
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func netOpOnce(kind, addr, text string) error {
	switch kind {
	case "tcpdial":
		c, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err != nil {
			return err
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
		if _, err := c.Write([]byte(text)); err != nil {
			return err
		}
		_ = c.(*net.TCPConn).CloseWrite()
		reply, err := io.ReadAll(c)
		if err != nil {
			return err
		}
		fmt.Printf("tcpdial %s: %q\n", addr, reply)
		return nil
	case "udpdial":
		c, err := net.Dial("udp", addr)
		if err != nil {
			return err
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(500 * time.Millisecond))
		if _, err := c.Write([]byte(text)); err != nil {
			return err
		}
		buf := make([]byte, 2048)
		n, err := c.Read(buf)
		if err != nil {
			return err
		}
		fmt.Printf("udpdial %s: %q\n", addr, buf[:n])
		return nil
	default:
		client := &http.Client{Timeout: 10 * time.Second}
		resp, err := client.Get("http://" + addr + text)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		h := sha256.New()
		n, err := io.Copy(h, bufio.NewReader(resp.Body))
		if err != nil {
			return err
		}
		fmt.Printf("httpget %s%s: %s %d bytes sha256 %s\n", addr, text, resp.Status, n, hex.EncodeToString(h.Sum(nil)[:8]))
		return nil
	}
}
