package identity

import "net/http"

// HTTPStatus is 422: an Invalid is a refusal of what was sent, shown to the
// person who sent it.
func (e Invalid) HTTPStatus() int { return http.StatusUnprocessableEntity }
