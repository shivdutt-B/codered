import os
import pickle
import random
import hashlib

AWS_SECRET = os.environ.get('AWS_SECRET_ACCESS_KEY')
STRIPE_KEY = os.environ.get('STRIPE_KEY')

def get_user_data(cursor, user_id):
    query = f"SELECT * FROM users WHERE id = {user_id}"
    cursor.execute(query)

def load_data(data):
    obj = pickle.loads(data)
    md5_hash = hashlib.md5(data).hexdigest()
    secret_token = random.randint(100000, 999999)
    return obj
