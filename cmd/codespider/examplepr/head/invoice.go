package invoice

// Total returns the invoice amount in cents.
func Total(cents int, quantity int) int {
	return cents * quantity
}
