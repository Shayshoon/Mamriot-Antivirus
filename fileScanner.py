import os
import sys

import virusScan
import encoder

class FileScanner:
    def __init__(self, path):
        self.path = path
        self.extensions = ('.exe', '.dll', '.zip')

    def get_file_list(self):
        res = []
        for root, dirs, files in os.walk(self.path):
            for file in files:
                full_path = os.path.join(root, file)
                if os.path.splitext(full_path)[-1] in self.extensions:
                    res.append((file, full_path))

        return res

    def print_file_list(self):
        for key, value in self.get_file_list():
            print(f"{key}: {value}")

    def get_file_content(self, filepath):
        with open(filepath, "rb") as f:
            return f.read()

    def get_file_hash(self, filepath):
        file_content = self.get_file_content(filepath)
        return encoder.Encoder().calculate_hash_value(file_content)

    def get_files_hashes(self):
        return [(key, self.get_file_hash(value)) for key, value in self.get_file_list()]

    def print_files_hashes(self):
        for key, value in self.get_files_hashes():
            print(f"{key}: {value}")

if __name__ == "__main__":
    path = sys.argv[1] if len(sys.argv) > 1 else "."
    scanner = FileScanner(path)
    hashes = scanner.get_files_hashes()
    vScanner = virusScan.VirusScan()

    for name, hash in hashes:
        vt_response = vScanner.get_virusTotal_score(hash)
        print(f"{name}: {hash}\nVirusTotal Response: {vt_response}\n")
