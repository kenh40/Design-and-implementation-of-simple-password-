import hashlib

# ---------- PasswordSecurity Class ----------
class PasswordSecurity:
    @staticmethod
    def hash_password(password):
        """Return SHA-256 hash of the password as a hexadecimal string."""
        return hashlib.sha256(password.encode()).hexdigest()

    @staticmethod
    def check_strength(password):
        """Check if password meets strength requirements."""
        if len(password) < 8:
            return False
        if not any(char.isupper() for char in password):
            return False
        if not any(char.islower() for char in password):
            return False
        if not any(char.isdigit() for char in password):
            return False
        return True

# ---------- User Class ----------
class User:
    def __init__(self, username, hashed_password):
        self.username = username
        self.hashed_password = hashed_password

    def __str__(self):
        # Display user safely (never show the hash in a real system!)
        return f"User: {self.username}"

# ---------- AuthenticationSystem Class ----------
class AuthenticationSystem:
    def __init__(self):
        self.users = {}          # username -> User object

    def register(self, username, password):
        """Register a new user with a strong password."""
        # Check if username already exists
        if username in self.users:
            return "Username already exists. Choose another."

        # Validate password strength
        if not PasswordSecurity.check_strength(password):
            return ("Password is too weak.\n"
                    "It must be at least 8 characters long and include "
                    "uppercase, lowercase, and a digit.")

        # Hash the password and store the user
        hashed_pw = PasswordSecurity.hash_password(password)
        self.users[username] = User(username, hashed_pw)
        return "Registration successful!"

    def login(self, username, password):
        """Authenticate a user."""
        user = self.users.get(username)
        if not user:
            return "Login failed: User not found.", False

        # Hash the input password and compare with stored hash
        if PasswordSecurity.hash_password(password) == user.hashed_password:
            return f"Login successful! Welcome, {username}.", True
        else:
            return "Login failed: Incorrect password.", False

    def display_users(self):
        """(Optional) Show all registered usernames."""
        if not self.users:
            print("No users registered.")
        else:
            print("Registered users:")
            for username in self.users:
                print(f" - {username}")

# ---------- Main Program (Interactive Demo) ----------
def main():
    system = AuthenticationSystem()

    while True:
        print("\n=== Password Strength Checker & Auth System ===")
        print("1. Register")
        print("2. Login")
        print("3. Exit")
        choice = input("Choose an option: ").strip()

        if choice == '1':
            username = input("Enter username: ").strip()
            password = input("Enter password: ").strip()
            result = system.register(username, password)
            print(result)

        elif choice == '2':
            username = input("Enter username: ").strip()
            password = input("Enter password: ").strip()
            message, success = system.login(username, password)
            print(message)
            if success:
                # Here you could call a protected function
                print("You now have access to the secure area.")

        elif choice == '3':
            print("Goodbye!")
            break

        else:
            print("Invalid option. Please try again.")

if __name__ == "__main__":
    main()
