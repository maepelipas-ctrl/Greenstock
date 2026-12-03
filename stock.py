
"""
GreenStock - Stock Management Backend
Step 50.2

Features:
- Record incoming stock
- Automatically update product quantities
- Save stock transaction history
- Display stock summary
- Prevent invalid stock entries
- Use MariaDB transactions for data consistency
"""

import logging

from db import get_db_connection


logger = logging.getLogger(__name__)

MAX_STOCK_IN = 1000000
MAX_PRODUCT_QUANTITY = 2147483647


# ==========================================
# DATABASE CLEANUP
# ==========================================

def close_database(connection, cursor):
    if cursor is not None:
        try:
            cursor.close()
        except Exception:
            logger.exception("Unable to close stock cursor")

    if connection is not None:
        try:
            connection.close()
        except Exception:
            logger.exception("Unable to close stock connection")


# ==========================================
# INPUT VALIDATION
# ==========================================

def validate_positive_integer(value):
    """
    Accept only positive whole numbers.
    Reject decimal numbers, negative values,
    zero, booleans and invalid strings.
    """

    if isinstance(value, bool):
        return None

    if not isinstance(value, (int, str)):
        return None

    text = str(value).strip()

    if not text or not text.isascii() or not text.isdecimal():
        return None

    try:
        number = int(text)
    except (ValueError, TypeError, OverflowError):
        return None

    if number <= 0:
        return None

    return number


# ==========================================
# ADD INCOMING STOCK
# ==========================================

def add_stock(product_id, user_id, quantity, notes=""):
    """
    Add incoming stock to a product.

    This function must be called only after
    the Flask route verifies the user session.

    Returns:
        (success, message)
    """

    product_id = validate_positive_integer(product_id)
    user_id = validate_positive_integer(user_id)
    quantity = validate_positive_integer(quantity)

    if product_id is None:
        return False, "Invalid product ID."

    if user_id is None:
        return False, "Invalid user ID."

    if quantity is None:
        return False, "Stock quantity must be a positive whole number."

    if quantity > MAX_STOCK_IN:
        return (
            False,
            "Maximum stock-in quantity is 1,000,000 units.",
        )

    notes = str(notes or "").strip()

    if len(notes) > 1000:
        return False, "Notes cannot exceed 1,000 characters."

    connection = None
    cursor = None

    try:
        connection = get_db_connection()
        cursor = connection.cursor(dictionary=True)

        connection.start_transaction()

        # Lock the product while calculating
        # and updating its stock quantity.
        cursor.execute(
            """
            SELECT
                product_id,
                product_name,
                quantity
            FROM products
            WHERE product_id = %s
            FOR UPDATE
            """,
            (product_id,),
        )

        product = cursor.fetchone()

        if product is None:
            connection.rollback()
            return False, "Product not found."

        current_quantity = int(product["quantity"])
        new_quantity = current_quantity + quantity

        if new_quantity > MAX_PRODUCT_QUANTITY:
            connection.rollback()
            return False, "Resulting stock quantity is too large."

        # Confirm the user exists before creating
        # a stock transaction attributed to them.
        cursor.execute(
            """
            SELECT user_id
            FROM users
            WHERE user_id = %s
            LIMIT 1
            """,
            (user_id,),
        )

        if cursor.fetchone() is None:
            connection.rollback()
            return False, "User account not found."

        # Update product quantity.
        cursor.execute(
            """
            UPDATE products
            SET quantity = %s
            WHERE product_id = %s
            """,
            (new_quantity, product_id),
        )

        # Record stock-in history.
        cursor.execute(
            """
            INSERT INTO stock_transactions (
                product_id,
                user_id,
                transaction_type,
                quantity,
                notes
            )
            VALUES (%s, %s, %s, %s, %s)
            """,
            (
                product_id,
                user_id,
                "STOCK_IN",
                quantity,
                notes or None,
            ),
        )

        # Both database operations must succeed.
        connection.commit()

        return (
            True,
            f"Successfully added {quantity} units of "
            f"{product['product_name']}. "
            f"New stock quantity: {new_quantity}.",
        )

    except Exception:
        if connection is not None:
            try:
                connection.rollback()
            except Exception:
                logger.exception("Stock rollback failed")

        logger.exception("Unable to record incoming stock")

        return (
            False,
            "Unable to record incoming stock. Please try again.",
        )

    finally:
        close_database(connection, cursor)


# ==========================================
# GET STOCK TRANSACTION HISTORY
# ==========================================

def get_stock_history(limit=50):
    """
    Retrieve recent stock transactions.

    Maximum records returned: 100.
    """

    try:
        limit = int(limit)
    except (ValueError, TypeError, OverflowError):
        limit = 50

    limit = max(1, min(limit, 100))

    connection = None
    cursor = None

    try:
        connection = get_db_connection()
        cursor = connection.cursor(dictionary=True)

        cursor.execute(
            """
            SELECT
                st.transaction_id,
                st.product_id,
                p.product_name,
                st.user_id,
                st.transaction_type,
                st.quantity,
                st.notes,
                st.transaction_date
            FROM stock_transactions AS st
            INNER JOIN products AS p
                ON st.product_id = p.product_id
            ORDER BY
                st.transaction_date DESC,
                st.transaction_id DESC
            LIMIT %s
            """,
            (limit,),
        )

        return cursor.fetchall()

    except Exception:
        logger.exception("Unable to retrieve stock history")
        return []

    finally:
        close_database(connection, cursor)


# ==========================================
# GET STOCK SUMMARY
# ==========================================

def get_stock_summary():
    """
    Retrieve total products, available units,
    and number of low-stock products.
    """

    connection = None
    cursor = None

    try:
        connection = get_db_connection()
        cursor = connection.cursor(dictionary=True)

        cursor.execute(
            """
            SELECT
                COUNT(*) AS total_products,

                COALESCE(
                    SUM(quantity),
                    0
                ) AS total_units,

                COALESCE(
                    SUM(
                        CASE
                            WHEN quantity <= low_stock_level
                            THEN 1
                            ELSE 0
                        END
                    ),
                    0
                ) AS low_stock_products

            FROM products
            """
        )

        result = cursor.fetchone()

        return {
            "total_products": int(result["total_products"]),
            "total_units": int(result["total_units"]),
            "low_stock_products": int(
                result["low_stock_products"]
            ),
        }

    except Exception:
        logger.exception("Unable to retrieve stock summary")

        return {
            "total_products": 0,
            "total_units": 0,
            "low_stock_products": 0,
        }

    finally:
        close_database(connection, cursor)
