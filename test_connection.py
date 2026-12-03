
from db import get_db_connection

try:
    connection = get_db_connection()

    if connection.is_connected():
        print("SUCCESS: Connected to GreenStock database!")

    connection.close()

except Exception as error:
    print("DATABASE CONNECTION FAILED:")
    print(error)
