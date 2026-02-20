package authutil

import "golang.org/x/crypto/bcrypt"

// HashPassword generates a bcrypt hash of the password.
// HashPassword генерирует bcrypt хеш пароля.
func HashPassword(password string) (string, error) {
	bytes, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	return string(bytes), err
}

// VerifyPassword checks if the provided password matches the hashed password.
// VerifyPassword проверяет, совпадает ли предоставленный пароль с хешированным паролем.
func VerifyPassword(password, hash string) bool {
	err := bcrypt.CompareHashAndPassword([]byte(hash), []byte(password))
	return err == nil
}
