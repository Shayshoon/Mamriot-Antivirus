import os
import requests
from dotenv import load_dotenv

class VirusScan:
    def __init__(self):
        load_dotenv()
        self.key = os.getenv("VIRUSTOTAL_KEY")
        self.base_url = "https://www.virustotal.com/api/v3/files"
        self.headers = {"accept": "application/json", "x-apikey": self.key}

    def get_virusTotal_score(self, hash):
        url = f"{self.base_url}/{hash}"
        try:
            response = requests.get(url, headers=self.headers)
            return response.json()["data"]["attributes"]["last_analysis_stats"]
        except:
            return response.json()["error"]["message"]