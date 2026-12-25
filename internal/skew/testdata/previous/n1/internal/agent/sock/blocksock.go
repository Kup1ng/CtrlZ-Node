package sock

import (
	"errors"
)

type ServeFrame struct {
	Name     string `json:"name"`
	Port     uint16 `json:"port"`
	Endpoint []byte `json:"endpoint"`
	Account  []byte `json:"account"`
	Source   []byte `json:"src"`
	PageHash []byte `json:"page_hash,omitempty"`
}

func (f *ServeFrame) check() error {
	if err := hostOrIP("serve name", f.Name); err != nil {
		return err
	}
	if f.Port != 80 && f.Port != 443 {
		return errors.New("sock: serve port is not 80 or 443")
	}
	if err := lenIs("endpoint", f.Endpoint, 16); err != nil {
		return err
	}
	if err := lenIs("account", f.Account, 16); err != nil {
		return err
	}
	if err := srcIP("serve source", f.Source); err != nil {
		return err
	}
	return lenIs("page_hash", f.PageHash, 0, 32)
}

var ServeCodec = Codec[ServeFrame]{Check: (*ServeFrame).check}

const (
	BlockNeedPage     = "need_page"
	BlockNeedKey      = "need_key"
	BlockPage         = "page"
	BlockEpoch        = "epoch"
	BlockIntermediate = "intermediate"
	BlockUnblock      = "unblock"
)

const (
	MaxPageBlob = 512 << 10

	MaxChain   = 4
	MaxCertDER = 16 << 10

	MaxKeyDER = 4 << 10

	MaxUnblockName    = 253
	MaxUnblockMessage = 8 << 10
)

type BlockMsg struct {
	Type string `json:"t"`

	NeedPage     *NeedPage     `json:"need_page,omitempty"`
	NeedKey      *NeedKey      `json:"need_key,omitempty"`
	Page         *PageMsg      `json:"page,omitempty"`
	Epoch        *EpochMsg     `json:"epoch,omitempty"`
	Intermediate *Intermediate `json:"intermediate,omitempty"`
	Unblock      *UnblockMsg   `json:"unblock,omitempty"`
}

type NeedPage struct {
	Hash []byte `json:"hash"`
}

type NeedKey struct {
	Endpoint []byte `json:"endpoint"`
	Account  []byte `json:"account"`
}

type PageMsg struct {
	Hash []byte `json:"hash"`
	Blob []byte `json:"blob,omitempty"`
}

type EpochMsg struct {
	Epoch []byte `json:"epoch"`
}

type Intermediate struct {
	Account  []byte   `json:"account"`
	Epoch    []byte   `json:"epoch"`
	Chain    [][]byte `json:"chain"`
	Key      []byte   `json:"key"`
	NotAfter int64    `json:"not_after"`
}

type UnblockMsg struct {
	Endpoint []byte `json:"endpoint"`
	Profile  []byte `json:"profile"`
	Name     string `json:"name"`
	Message  string `json:"message"`
	At       int64  `json:"at"`
}

var BlockCodec = Codec[BlockMsg]{Check: (*BlockMsg).check}

func MayBlockSend(t string) bool {
	return t == BlockNeedPage || t == BlockNeedKey || t == BlockUnblock
}

func MayAgentSend(t string) bool {
	return t == BlockPage || t == BlockEpoch || t == BlockIntermediate
}

func (m *BlockMsg) check() error {
	return one(m.Type,
		field{BlockNeedPage, m.NeedPage != nil, func() error { return lenIs("hash", m.NeedPage.Hash, 32) }},
		field{BlockNeedKey, m.NeedKey != nil, func() error {
			if err := lenIs("endpoint", m.NeedKey.Endpoint, 16); err != nil {
				return err
			}
			return lenIs("account", m.NeedKey.Account, 16)
		}},
		field{BlockPage, m.Page != nil, func() error {
			if err := lenIs("hash", m.Page.Hash, 32); err != nil {
				return err
			}
			return lenMax("page blob", len(m.Page.Blob), MaxPageBlob)
		}},
		field{BlockEpoch, m.Epoch != nil, func() error { return lenIs("epoch", m.Epoch.Epoch, 8) }},
		field{BlockIntermediate, m.Intermediate != nil, func() error { return m.Intermediate.check() }},
		field{BlockUnblock, m.Unblock != nil, func() error { return m.Unblock.check() }},
	)
}

func (i *Intermediate) check() error {
	if err := lenIs("account", i.Account, 16); err != nil {
		return err
	}
	if err := lenIs("epoch", i.Epoch, 8); err != nil {
		return err
	}
	if n := len(i.Chain); n < 1 || n > MaxChain {
		return errors.New("sock: intermediate chain has 1 to 4 certificates")
	}
	for _, c := range i.Chain {
		if len(c) == 0 || len(c) > MaxCertDER {
			return errors.New("sock: intermediate certificate has the wrong size")
		}
	}
	if len(i.Key) == 0 || len(i.Key) > MaxKeyDER {
		return errors.New("sock: intermediate key has the wrong size")
	}
	if i.NotAfter <= 0 {
		return errors.New("sock: intermediate has no end")
	}
	return nil
}

func (u *UnblockMsg) check() error {
	if err := lenIs("endpoint", u.Endpoint, 16); err != nil {
		return err
	}
	if err := lenIs("profile", u.Profile, 16); err != nil {
		return err
	}
	if u.Name == "" {
		return errors.New("sock: unblock without a name")
	}
	if err := lenMax("unblock name", len(u.Name), MaxUnblockName); err != nil {
		return err
	}
	return lenMax("unblock message", len(u.Message), MaxUnblockMessage)
}
