class Encoder:
    def calculate_hash_value(self, bin):
        import hashlib
        file_hash = hashlib.md5()
        file_hash.update(bin)
        return file_hash.hexdigest()
