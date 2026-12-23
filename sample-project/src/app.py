import hashlib
import pickle
import random
from lxml import etree


def get_user(user_id):
    cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")


def calc(expr):
    result = eval(expr)
    return result


def parse_xml(path):
    tree = etree.parse(path)
    return tree


def load_blob(data):
    return pickle.loads(data)


def weak_hash(data):
    return hashlib.md5(data).hexdigest()


def new_token():
    return random.randint(100000, 999999)
