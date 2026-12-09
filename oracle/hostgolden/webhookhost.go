package main

import (
	"bufio"
	"fmt"

	k8snet "k8s.io/apimachinery/pkg/util/net"
)

func init() { register("webhookhost", webhookHostStep) }

// webhookHostStep records the address webhook/pkg/cli serves on when
// -address is empty: k8s.io/apimachinery's ChooseHostInterface on this host.
func webhookHostStep(w *bufio.Writer) error {
	ip, err := k8snet.ChooseHostInterface()
	if err != nil {
		fmt.Fprintf(w, "err %v\n", err)
		return nil
	}
	fmt.Fprintf(w, "ip %s\n", ip)
	return nil
}
