
"""
GreenStock - Basic Product Management
Step 49.2

Features:
- Add products
- View products
- Search products
- Edit products
- Safely delete products
- Identify low-stock products

Database: greenstock_db (MariaDB)

All user-provided values use parameterized SQL.
"""

import logging
from decimal import Decimal, InvalidOperation

from db import get_db_connection


logger = logging.getLogger(__name__)


# ==========================================
# DATABASE CLEANUP
# ==========================================

def close_database(connection, cursor):
    if cursor is not None:
        try:
            cursor.close()
        except Exception:
            logger.exception("Unable to close product cursor")

    if connection is not None:
        try:
            connection.close()
        except Exception:
            logger.exception("Unable to close product connection")


# ==========================================
# INPUT VALIDATION
# ==========================================

def validate_product(
    category_id,
    product_name,
    description,
    price,
    quantity,
    low_stock_level,
):
    """
    Validate product information before database writes.

    Returns:
        (success, message, cleaned_data)
    """

    name = str(product_name or "").strip()

    if not name:
        return False, "Product name is required.", None

    if len(name) > 100:
        return False, "Product name is too long.", None

    details = str(description or "").strip()

    if len(details) > 1000:
        return False, "Description is too long.", None

    try:
        product_price = Decimal(str(price))
    except (InvalidOperation, ValueError, TypeError):
        return False, "Invalid product price.", None

    if (
        not product_price.is_finite()
        or product_price <= 0
        or product_price > Decimal("99999999.99")
    ):
        return False, "Please enter a valid price.", None

    # Currency values are stored with at most two decimals.
    if product_price.as_tuple().exponent < -2:
        return (
            False,
            "Price cannot have more than two decimal places.",
            None,
        )

    try:
        stock_quantity = int(quantity)
        minimum_stock = int(low_stock_level)
    except (ValueError, TypeError, OverflowError):
        return False, "Invalid stock quantity.", None

    # Reject decimal quantities such as 2.5.
    if (
        str(quantity).strip() != str(stock_quantity)
        or str(low_stock_level).strip() != str(minimum_stock)
    ):
        return False, "Stock quantities must be whole numbers.", None

    if stock_quantity < 0 or minimum_stock < 0:
        return False, "Stock quantities cannot be negative.", None

    if stock_quantity > 100000000 or minimum_stock > 100000000:
        return False, "Stock quantity is too large.", None

    if category_id in (None, ""):
        cleaned_category = None
    else:
        try:
            cleaned_category = int(category_id)
        except (ValueError, TypeError, OverflowError):
            return False, "Invalid product category.", None

        if (
            cleaned_category <= 0
            or str(category_id).strip() != str(cleaned_category)
        ):
            return False, "Invalid product category.", None

    return True, "Valid product information.", {
        "category_id": cleaned_category,
        "product_name": name,
        "description": details or None,
        "price": product_price,
        "quantity": stock_quantity,
        "low_stock_level": minimum_stock,
    }


# ==========================================
# CATEGORY VALIDATION
# ==========================================

def category_exists(cursor, category_id):
    if category_id is None:
        return True

    cursor.execute(
        """
        SELECT category_id
        FROM categories
        WHERE category_id = %s
        LIMIT 1
        """,
        (category_id,),
    )

    return cursor.fetchone() is not None


# ==========================================
# ADD PRODUCT
# ==========================================

def add_product(
    category_id,
    product_name,
    description,
    price,
    quantity,
    low_stock_level,
):
    valid, message, data = validate_product(
        category_id,
        product_name,
        description,
        price,
        quantity,
        low_stock_level,
    )

    if not valid:
        return False, message

    connection = None
    cursor = None

    try:
        connection = get_db_connection()
        cursor = connection.cursor()

        if not category_exists(cursor, data["category_id"]):
            return False, "Selected category does not exist."

        cursor.execute(
            """
            INSERT INTO products (
                category_id,
                product_name,
                description,
                price,
                quantity,
                low_stock_level
            )
            VALUES (%s, %s, %s, %s, %s, %s)
            """,
            (
                data["category_id"],
                data["product_name"],
                data["description"],
                data["price"],
                data["quantity"],
                data["low_stock_level"],
            ),
        )

        connection.commit()

        return True, "Product added successfully."

    except Exception:
        if connection is not None:
            connection.rollback()

        logger.exception("Unable to add product")

        return False, "Unable to add product."

    finally:
        close_database(connection, cursor)


# ==========================================
# VIEW ALL PRODUCTS
# ==========================================

def get_all_products():
    connection = None
    cursor = None

    try:
        connection = get_db_connection()
        cursor = connection.cursor(dictionary=True)

        cursor.execute(
            """
            SELECT
                p.*,
                c.category_name
            FROM products AS p
            LEFT JOIN categories AS c
                ON p.category_id = c.category_id
            ORDER BY p.product_id DESC
            """
        )

        return cursor.fetchall()

    except Exception:
        logger.exception("Unable to retrieve products")
        return []

    finally:
        close_database(connection, cursor)


# ==========================================
# GET SINGLE PRODUCT
# ==========================================

def get_product_by_id(product_id):
    try:
        product_id = int(product_id)

        if product_id <= 0:
            return None

    except (ValueError, TypeError):
        return None

    connection = None
    cursor = None

    try:
        connection = get_db_connection()
        cursor = connection.cursor(dictionary=True)

        cursor.execute(
            """
            SELECT
                p.*,
                c.category_name
            FROM products AS p
            LEFT JOIN categories AS c
                ON p.category_id = c.category_id
            WHERE p.product_id = %s
            LIMIT 1
            """,
            (product_id,),
        )

        return cursor.fetchone()

    except Exception:
        logger.exception("Unable to retrieve product")
        return None

    finally:
        close_database(connection, cursor)


# ==========================================
# SEARCH PRODUCTS
# ==========================================

def search_products(keyword):
    keyword = str(keyword or "").strip()

    if not keyword:
        return get_all_products()

    if len(keyword) > 100:
        return []

    connection = None
    cursor = None

    try:
        connection = get_db_connection()
        cursor = connection.cursor(dictionary=True)

        # Escape SQL LIKE wildcards so searches are literal.
        escaped = (
            keyword
            .replace("!", "!!")
            .replace("%", "!%")
            .replace("_", "!_")
        )

        cursor.execute(
            """
            SELECT
                p.*,
                c.category_name
            FROM products AS p
            LEFT JOIN categories AS c
                ON p.category_id = c.category_id
            WHERE p.product_name LIKE %s ESCAPE '!'
            ORDER BY p.product_id DESC
            """,
            (f"%{escaped}%",),
        )

        return cursor.fetchall()

    except Exception:
        logger.exception("Unable to search products")
        return []

    finally:
        close_database(connection, cursor)


# ==========================================
# EDIT PRODUCT
# ==========================================

def update_product(
    product_id,
    category_id,
    product_name,
    description,
    price,
    quantity,
    low_stock_level,
):
    try:
        product_id = int(product_id)

        if product_id <= 0:
            return False, "Invalid product ID."

    except (ValueError, TypeError):
        return False, "Invalid product ID."

    valid, message, data = validate_product(
        category_id,
        product_name,
        description,
        price,
        quantity,
        low_stock_level,
    )

    if not valid:
        return False, message

    connection = None
    cursor = None

    try:
        connection = get_db_connection()
        cursor = connection.cursor()

        cursor.execute(
            """
            SELECT product_id
            FROM products
            WHERE product_id = %s
            FOR UPDATE
            """,
            (product_id,),
        )

        if cursor.fetchone() is None:
            return False, "Product not found."

        if not category_exists(cursor, data["category_id"]):
            return False, "Selected category does not exist."

        cursor.execute(
            """
            UPDATE products
            SET
                category_id = %s,
                product_name = %s,
                description = %s,
                price = %s,
                quantity = %s,
                low_stock_level = %s
            WHERE product_id = %s
            """,
            (
                data["category_id"],
                data["product_name"],
                data["description"],
                data["price"],
                data["quantity"],
                data["low_stock_level"],
                product_id,
            ),
        )

        connection.commit()

        return True, "Product updated successfully."

    except Exception:
        if connection is not None:
            connection.rollback()

        logger.exception("Unable to update product")

        return False, "Unable to update product."

    finally:
        close_database(connection, cursor)


# ==========================================
# DELETE PRODUCT SAFELY
# ==========================================

def delete_product(product_id):
    """
    Remove products that have no transaction history.

    Products associated with sales or stock transactions
    cannot be deleted.
    """

    try:
        product_id = int(product_id)

        if product_id <= 0:
            return False, "Invalid product ID."

    except (ValueError, TypeError):
        return False, "Invalid product ID."

    connection = None
    cursor = None

    try:
        connection = get_db_connection()
        cursor = connection.cursor()

        cursor.execute(
            """
            SELECT product_id
            FROM products
            WHERE product_id = %s
            FOR UPDATE
            """,
            (product_id,),
        )

        if cursor.fetchone() is None:
            return False, "Product not found."

        cursor.execute(
            """
            SELECT 1
            FROM sale_items
            WHERE product_id = %s
            LIMIT 1
            """,
            (product_id,),
        )

        if cursor.fetchone() is not None:
            return (
                False,
                "This product has sales history "
                "and cannot be deleted.",
            )

        cursor.execute(
            """
            SELECT 1
            FROM stock_transactions
            WHERE product_id = %s
            LIMIT 1
            """,
            (product_id,),
        )

        if cursor.fetchone() is not None:
            return (
                False,
                "This product has stock transaction "
                "history and cannot be deleted.",
            )

        cursor.execute(
            """
            DELETE FROM products
            WHERE product_id = %s
            """,
            (product_id,),
        )

        connection.commit()

        return True, "Product deleted successfully."

    except Exception:
        if connection is not None:
            connection.rollback()

        logger.exception("Unable to delete product")

        return (
            False,
            "Unable to delete product. "
            "It may be referenced by another record.",
        )

    finally:
        close_database(connection, cursor)


# ==========================================
# LOW-STOCK PRODUCTS
# ==========================================

def get_low_stock_products():
    connection = None
    cursor = None

    try:
        connection = get_db_connection()
        cursor = connection.cursor(dictionary=True)

        cursor.execute(
            """
            SELECT
                p.*,
                c.category_name
            FROM products AS p
            LEFT JOIN categories AS c
                ON p.category_id = c.category_id
            WHERE p.quantity <= p.low_stock_level
            ORDER BY
                p.quantity ASC,
                p.product_name ASC
            """
        )

        return cursor.fetchall()

    except Exception:
        logger.exception("Unable to retrieve low-stock products")
        return []

    finally:
        close_database(connection, cursor)
