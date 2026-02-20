package authutil

import (
	// "net/http"
	authtypes "auth_gateway/internal/auth/types"
	"errors"
	"fmt"
	"net/mail"
	"regexp"
	"unicode"

	"github.com/go-playground/validator/v10"
	// "github.com/gofiber/fiber/v2"
)

type ValidationError struct {
	Field   string
	Rule    string
	Message string
}

func (e *ValidationError) Error() string {
	return fmt.Sprintf("validation error field: \"%s\", rule: \"%s\", message: \"%s\"", e.Field, e.Rule, e.Message)
}

var validate = validator.New()

func init() {
	validate.RegisterValidation("alphanumscore", validateAlphanumscore)
}

func validateAlphanumscore(fl validator.FieldLevel) bool {
	match, _ := regexp.MatchString("^[a-zA-Z0-9_]+$", fl.Field().String())
	return match
}

func ValidateSignupInput(input authtypes.SignupInput) ([]ValidationError, error) {
	resultErrs := make([]ValidationError, 0, 9)

	err := validate.Struct(input)

	var valErrs validator.ValidationErrors
	if errors.As(err, &valErrs) {
		for _, err := range valErrs {
			rule := err.Tag()
			var msg string = "validation error"

			switch rule {
			case "required":
				msg = "field is required"
			case "email":
				msg = "email is incorrect"
			case "min":
				msg = fmt.Sprintf("min length is %s", err.Param())
			case "max":
				msg = fmt.Sprintf("max length is %s", err.Param())
			case "alphanumscore":
				msg = "only alphanumerics and underscores are allowed"
			}

			resultErrs = append(resultErrs, ValidationError{
				Field:   err.Field(),
				Rule:    rule,
				Message: msg,
			})
		}
	} else if err != nil {
		return resultErrs, fmt.Errorf("Invalid validation: %w", err)
	}

	return resultErrs, nil
}

func ValidatePasswordStrength(password string) []ValidationError {
	valErrs := make([]ValidationError, 0, 5)

	var (
		hasUpper     = false
		hasLower     = false
		hasDigit     = false
		hasSpecial   = false
		noWhitespace = true
	)

	for _, char := range password {
		if unicode.IsUpper(char) {
			hasUpper = true
		}
		if unicode.IsLower(char) {
			hasLower = true
		}
		if unicode.IsDigit(char) {
			hasDigit = true
		}
		if unicode.IsPunct(char) || unicode.IsSymbol(char) {
			hasSpecial = true
		}
		if unicode.IsSpace(char) {
			noWhitespace = false
		}
	}

	if !hasUpper {
		valErrs = append(valErrs, ValidationError{
			Field:   "password",
			Rule:    "upper_required",
			Message: "at least one uppercase letter is required",
		})
	}
	if !hasLower {
		valErrs = append(valErrs, ValidationError{
			Field:   "password",
			Rule:    "lower_required",
			Message: "at least one lowercase letter is required",
		})
	}
	if !hasDigit {
		valErrs = append(valErrs, ValidationError{
			Field:   "password",
			Rule:    "digit_required",
			Message: "at least one digit is required",
		})
	}
	if !hasSpecial {
		valErrs = append(valErrs, ValidationError{
			Field:   "password",
			Rule:    "special_required",
			Message: "at least one special symbol is required",
		})
	}
	if !noWhitespace {
		valErrs = append(valErrs, ValidationError{
			Field:   "password",
			Rule:    "no_whitespace",
			Message: "whitespace is not allowed",
		})
	}

	return valErrs
}

// IsEmail checks if the provided string is a valid email address.
// IsEmail проверяет, является ли предоставленная строка корректным email адресом.
func IsEmail(email string) bool {
	_, err := mail.ParseAddress(email)
	return err == nil
}

// ErrorResponse represents a validation error structure.
// ErrorResponse представляет структуру ошибки валидации.
// ErrorResponse struct {
// 	Error       bool
// 	FailedField string
// 	Tag         string
// 	Value       interface{}
// }

// // validateStruct performs validation on a struct using validator tags.
// // validateStruct выполняет валидацию структуры, используя теги валидатора.
// func validateStruct(data interface{}) []ErrorResponse {
// 	validationErrors := []ErrorResponse{}

// 	errs := validate.Struct(data)

// 	if errs != nil {
// 		for _, err := range errs.(validator.ValidationErrors) {
// 			var elem ErrorResponse

// 			elem.FailedField = err.Field()
// 			elem.Tag = err.Tag()
// 			elem.Value = err.Value()
// 			elem.Error = true

// 			validationErrors = append(validationErrors, elem)
// 		}
// 	}

// 	return validationErrors
// }

// // Validate checks the struct fields against validation rules.
// // It returns an HTTP status code, error message, and a list of detailed errors if validation fails.
// // Validate проверяет поля структуры на соответствие правилам валидации.
// // Возвращает HTTP статус код, сообщение об ошибке и список детальных ошибок, если валидация не прошла.
// func Validate(data interface{}) (code int32, message string, errors []string) {
// 	if errs := validateStruct(data); len(errs) > 0 && errs[0].Error {
// 		errMsgs := make([]string, 0)

// 		for _, err := range errs {
// 			errMsgs = append(errMsgs, fmt.Sprintf(
// 				"[%s]: '%v' | Needs to implement '%s'",
// 				err.FailedField,
// 				err.Value,
// 				err.Tag,
// 			))
// 		}

// 		return http.StatusBadRequest, fiber.ErrBadRequest.Message, errMsgs
// 	}

// 	return 400, "", nil
// }

// // ParseFormData parses the request body into the provided struct.
// // ParseFormData парсит тело запроса в предоставленную структуру.
// func ParseFormData(c *fiber.Ctx, body interface{}) (code int32, message string, errors []string) {
// 	if err := c.BodyParser(body); err != nil {
// 		errMsgs := make([]string, 0)
// 		errMsgs = append(errMsgs, fiber.ErrUnprocessableEntity.Message)

// 		return http.StatusUnprocessableEntity, fiber.ErrUnprocessableEntity.Message, errMsgs
// 	}

// 	return 400, "", nil
// }

// // ParseFormDataAndValidate parses the request body and validates the struct fields.
// // ParseFormDataAndValidate парсит тело запроса и валидирует поля структуры.
// func ParseFormDataAndValidate(c *fiber.Ctx, body interface{}) (code int32, message string, errors []string) {
// 	if code, message, errors := ParseFormData(c, body); errors != nil {
// 		return code, message, errors
// 	}

// 	return Validate(body)
// }
