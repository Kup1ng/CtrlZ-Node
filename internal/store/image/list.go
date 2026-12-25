package image

// The lists a check of a whole image walks (p7-admin-ops 10.3).

// EndpointIDs lists the Endpoints of the image, in no order.
func (im *Image) EndpointIDs() [][16]byte {
	out := make([][16]byte, 0, len(im.byID))
	for id := range im.byID {
		out = append(out, id)
	}
	return out
}

// ProfileHashes lists the profiles the image was built with on disk, in no order.
func (im *Image) ProfileHashes() [][32]byte {
	out := make([][32]byte, 0, len(im.profiles))
	for h := range im.profiles {
		out = append(out, h)
	}
	return out
}
