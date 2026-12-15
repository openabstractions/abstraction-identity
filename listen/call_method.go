package listen

import "encoding/json"

// ServiceMethod returns the service and method the call's request envelope
// names under its exact keys, or empty strings for a frame that names none.
func (k *FramedCall) ServiceMethod() (service, method string) {
	if k == nil {
		return "", ""
	}
	var envelope map[string]json.RawMessage
	if json.Unmarshal(k.Frame, &envelope) != nil {
		return "", ""
	}
	_ = json.Unmarshal(envelope["service"], &service)
	_ = json.Unmarshal(envelope["method"], &method)
	return service, method
}
