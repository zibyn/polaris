// Package validation is the one validation error type: a failure a person
// caused, whose message says what to fix and whose HTTP status handlers map
// it to.
package validation

import "errors"

// Error is a validation failure safe to show the person who caused it.
type Error struct {
	Status  int
	Message string
}

func (e Error) Error() string { return e.Message }

// HTTPStatus is the status Error maps to.
func (e Error) HTTPStatus() int { return e.Status }

// Status maps err to the HTTP status and message of a validation error, if
// it is one: an Error carries its own status, while identity.Invalid (which
// implements HTTPStatus) is 422.
func Status(err error) (status int, message string, ok bool) {
	var e interface {
		error
		HTTPStatus() int
	}
	if errors.As(err, &e) {
		return e.HTTPStatus(), e.Error(), true
	}
	return 0, "", false
}
