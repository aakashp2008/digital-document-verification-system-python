import hashlib
import json
import os
import csv
import datetime

# File paths for persistent storage
USERS_FILE = "users.json"
DOCUMENTS_FILE = "documents.json"
HISTORY_FILE = "verification_history.json"


class DocumentVerificationSystem:
    def __init__(self):
        self.current_user = None
        self.initialize_storage()

    def initialize_storage(self):
        """Ensures that the necessary JSON files exist."""
        for filename in [USERS_FILE, DOCUMENTS_FILE, HISTORY_FILE]:
            if not os.path.exists(filename):
                with open(filename, "w") as f:
                    json.dump([], f)

    def hash_password(self, password):
        """Generates a SHA-256 hash for user passwords."""
        return hashlib.sha256(password.encode()).hexdigest()

    def load_data(self, filename):
        """Loads data from a JSON file."""
        if not os.path.exists(filename):
            return []
        try:
            with open(filename, "r") as f:
                return json.load(f)
        except json.JSONDecodeError:
            return []

    def save_data(self, filename, data):
        """Saves data to a JSON file."""
        with open(filename, "w") as f:
            json.dump(data, f, indent=4)

    # ==================== User Authentication ====================
    def register_user(self):
        """Registers a new system user."""
        print("\n--- User Registration ---")
        username = input("Enter username: ").strip()
        if not username:
            print("Username cannot be empty.")
            return

        users = self.load_data(USERS_FILE)
        if any(u["username"] == username for u in users):
            print("Username already exists. Choose another.")
            return

        password = input("Enter password: ")
        confirm_password = input("Confirm password: ")
        if password != confirm_password:
            print("Passwords do not match.")
            return

        role = input("Enter role (admin / verifier / user): ").strip().lower()
        if role not in ["admin", "verifier", "user"]:
            role = "user"

        new_user = {
            "username": username,
            "password": self.hash_password(password),
            "role": role,
            "created_at": str(datetime.datetime.now())
        }

        users.append(new_user)
        self.save_data(USERS_FILE, users)
        print(f"User '{username}' registered successfully with role '{role}'.")

    def login_user(self):
        """Authenticates an existing user."""
        print("\n--- User Login ---")
        username = input("Enter username: ").strip()
        password = input("Enter password: ")

        users = self.load_data(USERS_FILE)
        hashed_password = self.hash_password(password)

        for user in users:
            if user["username"] == username and user["password"] == hashed_password:
                self.current_user = user
                print(f"Login successful! Welcome back, {username} ({user['role']}).")
                return True

        print("Invalid username or password.")
        return False

    def logout_user(self):
        """Logs out the current session."""
        if self.current_user:
            print(f"User {self.current_user['username']} logged out.")
            self.current_user = None
        else:
            print("No user is currently logged in.")

    # ==================== Document Management ====================
    def generate_doc_hash(self, file_content):
        """Generates a SHA-256 hash for document integrity validation."""
        return hashlib.sha256(file_content.encode()).hexdigest()

    def register_document(self):
        """Registers or uploads a new document into the system."""
        if not self.current_user:
            print("Please log in first.")
            return

        print("\n--- Document Registration / Upload ---")
        doc_title = input("Enter Document Title: ").strip()
        owner_name = input("Enter Owner/Holder Name: ").strip()
        doc_type = input("Enter Document Type (e.g., Degree, ID, Certificate): ").strip()
        
        # Simulating file upload content via text or manual data input
        print("Choose content input method:")
        print("1. Type/Paste document text content")
        print("2. Read from local file path")
        choice = input("Enter choice (1 or 2): ").strip()

        file_content = ""
        if choice == "1":
            file_content = input("Enter document payload/text: ")
        elif choice == "2":
            path = input("Enter file path: ").strip()
            try:
                with open(path, "r", encoding="utf-8") as f:
                    file_content = f.read()
            except Exception as e:
                print(f"Error reading file: {e}")
                return
        else:
            print("Invalid choice.")
            return

        doc_hash = self.generate_doc_hash(file_content)
        doc_id = f"DOC-{hashlib.md5(doc_hash.encode()).hexdigest()[:8].upper()}"

        documents = self.load_data(DOCUMENTS_FILE)

        # Check for duplicate document hash
        if any(d["doc_hash"] == doc_hash for d in documents):
            print("Warning: A document with identical content is already registered!")
            return

        new_doc = {
            "doc_id": doc_id,
            "title": doc_title,
            "owner": owner_name,
            "type": doc_type,
            "doc_hash": doc_hash,
            "status": "Active",
            "registered_by": self.current_user["username"],
            "registered_at": str(datetime.datetime.now())
        }

        documents.append(new_doc)
        self.save_data(DOCUMENTS_FILE, documents)
        print(f"Document registered successfully! Assigned Verification ID: {doc_id}")

    # ==================== Verification & Management Engine ====================
    def verify_document(self):
        """Verifies a document by checking its content hash against the system records."""
        print("\n--- Document Verification ---")
        print("Choose content input method for verification:")
        print("1. Type/Paste document text content")
        print("2. Read from local file path")
        choice = input("Enter choice (1 or 2): ").strip()

        file_content = ""
        if choice == "1":
            file_content = input("Enter document payload/text: ")
        elif choice == "2":
            path = input("Enter file path: ").strip()
            try:
                with open(path, "r", encoding="utf-8") as f:
                    file_content = f.read()
            except Exception as e:
                print(f"Error reading file: {e}")
                return
        else:
            print("Invalid choice.")
            return

        doc_hash = self.generate_doc_hash(file_content)
        documents = self.load_data(DOCUMENTS_FILE)

        matched_doc = None
        for doc in documents:
            if doc["doc_hash"] == doc_hash:
                matched_doc = doc
                break

        verification_result = "Valid" if matched_doc and matched_doc["status"] == "Active" else "Invalid / Revoked"
        
        # Log verification attempt
        history = self.load_data(HISTORY_FILE)
        history_entry = {
            "attempted_at": str(datetime.datetime.now()),
            "verified_by": self.current_user["username"] if self.current_user else "Guest",
            "doc_id": matched_doc["doc_id"] if matched_doc else "UNKNOWN",
            "result": verification_result
        }
        history.append(history_entry)
        self.save_data(HISTORY_FILE, history)

        if matched_doc:
            if matched_doc["status"] == "Active":
                print("\n[SUCCESS] Document is GENUINE and ACTIVE!")
                print(f"Document ID   : {matched_doc['doc_id']}")
                print(f"Title         : {matched_doc['title']}")
                print(f"Owner         : {matched_doc['owner']}")
                print(f"Type          : {matched_doc['type']}")
                print(f"Registered At : {matched_doc['registered_at']}")
            else:
                print(f"\n[WARNING] Document match found, but status is '{matched_doc['status']}'.")
        else:
            print("\n[FAILED] Document verification failed! No matching record found or content has been tampered with.")

    def search_document(self):
        """Searches for documents by Verification ID or Title."""
        print("\n--- Search Documents ---")
        query = input("Enter Document ID or Title keywords to search: ").strip().lower()
        if not query:
            print("Search query cannot be empty.")
            return

        documents = self.load_data(DOCUMENTS_FILE)
        results = [d for d in documents if query in d["doc_id"].lower() or query in d["title"].lower()]

        if not results:
            print("No matching documents found.")
            return

        print(f"\nFound {len(results)} matching document(s):")
        for d in results:
            print(f"- [{d['doc_id']}] {d['title']} | Owner: {d['owner']} | Status: {d['status']}")

    def update_document_status(self):
        """Allows admins or verifiers to update/revoke document status."""
        if not self.current_user or self.current_user["role"] not in ["admin", "verifier"]:
            print("Access denied. Admin or Verifier role required.")
            return

        print("\n--- Update Document Status ---")
        doc_id = input("Enter Document ID to update: ").strip().upper()
        
        documents = self.load_data(DOCUMENTS_FILE)
        doc = next((d for d in documents if d["doc_id"] == doc_id), None)

        if not doc:
            print(f"Document with ID '{doc_id}' not found.")
            return

        print(f"Current Status: {doc['status']}")
        new_status = input("Enter new status (Active / Revoked / Suspended): ").strip().capitalize()
        if new_status not in ["Active", "Revoked", "Suspended"]:
            print("Invalid status option.")
            return

        doc["status"] = new_status
        self.save_data(DOCUMENTS_FILE, documents)
        print(f"Document {doc_id} status updated to '{new_status}' successfully.")

    def delete_document(self):
        """Deletes a document record (Admin only)."""
        if not self.current_user or self.current_user["role"] != "admin":
            print("Access denied. Administrator role required.")
            return

        print("\n--- Delete Document Record ---")
        doc_id = input("Enter Document ID to delete: ").strip().upper()

        documents = self.load_data(DOCUMENTS_FILE)
        initial_count = len(documents)
        documents = [d for d in documents if d["doc_id"] != doc_id]

        if len(documents) == initial_count:
            print(f"Document ID '{doc_id}' not found.")
            return

        self.save_data(DOCUMENTS_FILE, documents)
        print(f"Document record {doc_id} deleted successfully.")

    # ==================== Analytics & Reports ====================
    def generate_analytics(self):
        """Displays system analytics and summary counts."""
        if not self.current_user or self.current_user["role"] not in ["admin", "verifier"]:
            print("Access denied. Admin or Verifier role required.")
            return

        print("\n--- System Analytics Dashboard ---")
        documents = self.load_data(DOCUMENTS_FILE)
        users = self.load_data(USERS_FILE)
        history = self.load_data(HISTORY_FILE)

        total_docs = len(documents)
        active_docs = sum(1 for d in documents if d["status"] == "Active")
        revoked_docs = sum(1 for d in documents if d["status"] == "Revoked")
        suspended_docs = sum(1 for d in documents if d["status"] == "Suspended")
        total_users = len(users)
        total_verifications = len(history)
        valid_verifications = sum(1 for h in history if h["result"] == "Valid")

        print(f"Total Registered Documents : {total_docs}")
        print(f"  - Active                 : {active_docs}")
        print(f"  - Revoked                : {revoked_docs}")
        print(f"  - Suspended              : {suspended_docs}")
        print(f"Total System Users         : {total_users}")
        print(f"Total Verification Checks  : {total_verifications}")
        print(f"  - Successful Validations : {valid_verifications}")

    def export_verification_report_csv(self):
        """Exports verification history logs to a CSV report file."""
        if not self.current_user or self.current_user["role"] != "admin":
            print("Access denied. Administrator role required.")
            return

        print("\n--- Export Verification Report to CSV ---")
        filename = input("Enter output CSV filename (default 'verification_report.csv'): ").strip()
        if not filename:
            filename = "verification_report.csv"

        history = self.load_data(HISTORY_FILE)
        if not history:
            print("No verification history found to export.")
            return

        try:
            with open(filename, mode="w", newline="", encoding="utf-8") as csv_file:
                fieldnames = ["attempted_at", "verified_by", "doc_id", "result"]
                writer = csv.DictWriter(csv_file, fieldnames=fieldnames)
                writer.writeheader()
                for entry in history:
                    writer.writerow(entry)
            print(f"Report exported successfully to '{filename}'.")
        except Exception as e:
            print(f"Error exporting report: {e}")

    # ==================== Menu & Main Application Loop ====================
    def main_menu(self):
        """Displays the interactive menu-driven interface."""
        while True:
            print("\n==============================================")
            print("   DIGITAL DOCUMENT VERIFICATION SYSTEM")
            print("==============================================")
            if self.current_user:
                print(f"Logged in as: {self.current_user['username']} [{self.current_user['role'].upper()}]")
            else:
                print("Status: Not Logged In")
            print("-" * 46)
            
            if not self.current_user:
                print("1. Register User")
                print("2. Login")
                print("3. Verify Document (Guest/Public)")
                print("4. Exit")
            else:
                print("1. Register New Document / Upload")
                print("2. Verify Document Integrity")
                print("3. Search Documents")
                print("4. Update Document Status (Admin/Verifier)")
                print("5. Delete Document Record (Admin Only)")
                print("6. View Analytics Dashboard (Admin/Verifier)")
                print("7. Export Verification Report to CSV (Admin Only)")
                print("8. Logout")
                print("9. Exit")

            choice = input("\nEnter your choice: ").strip()

            if not self.current_user:
                if choice == "1":
                    self.register_user()
                elif choice == "2":
                    self.login_user()
                elif choice == "3":
                    self.verify_document()
                elif choice == "4":
                    print("Exiting application. Goodbye!")
                    break
                else:
                    print("Invalid choice. Please try again.")
            else:
                if choice == "1":
                    self.register_document()
                elif choice == "2":
                    self.verify_document()
                elif choice == "3":
                    self.search_document()
                elif choice == "4":
                    self.update_document_status()
                elif choice == "5":
                    self.delete_document()
                elif choice == "6":
                    self.generate_analytics()
                elif choice == "7":
                    self.export_verification_report_csv()
                elif choice == "8":
                    self.logout_user()
                elif choice == "9":
                    print("Exiting application. Goodbye!")
                    break
                else:
                    print("Invalid choice. Please try again.")


# ==================== Application Entry Point ====================
if __name__ == "__main__":
    system = DocumentVerificationSystem()
    system.main_menu()
