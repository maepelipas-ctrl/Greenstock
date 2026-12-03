
"""
GreenStock - Basic Sales Management
Step 51.2

Features:
- Record customer purchases
- Calculate totals using database prices
- Automatically deduct inventory
- Prevent sales with insufficient stock
- Save sales and sale items
- Record STOCK_OUT history
- Display sales history and summaries

Database: MariaDB (greenstock_db)
"""

import logging
from decimal import Decimal, InvalidOperation

from db import get_db_connection


logger = logging.getLogger(__name__)

MAX_SALE_QUANTITY = 1000000
MAX_SALE_AMOUNT = Decimal("99999999.99")


# ==========================================
# DATABASE CLEANUP
# ==========================================

def close_database(connection, cursor):
    if cursor is not None:
        try:
            cursor.close()
        except Exception:
            logger.exception("Unable to close sales cursor")

    if connection is not None:
        try:
            connection.close()
        except Exception:
            logger.exception("Unable to close sales connection")


# ==========================================
# INPUT VALIDATION
# ==========================================

def validate_positive_integer(value):
    """
    Accept only positive whole numbers.
    """

    if isinstance(value, bool):
        return None

    if not isinstance(value, (str, int)):
        return None

    text = str(value).strip()

    if (
        not text
        or not text.isascii()
        or not text.isdecimal()
        or len(text) > 12
    ):
        return None

    try:
        number = int(text)
    except (ValueError, TypeError, OverflowError):
        return None

    if number <= 0:
        return None

    return number


# ==========================================
# RECORD CUSTOMER SALE
# ==========================================

def record_sale(product_id, user_id, quantity):
    """
    Record a sale for one product.

    The Flask route must authenticate the user
    before calling this function.

    Returns:
        (success, message)

    Database operations:
    1. Lock the selected product
    2. Check available stock
    3. Calculate total from saved selling price
    4. Insert sales record
    5. Insert sale_items record
    6. Deduct inventory quantity
    7. Insert STOCK_OUT history
    8. Commit everything together
    """

    product_id = validate_positive_integer(product_id)
    user_id = validate_positive_integer(user_id)
    quantity = validate_positive_integer(quantity)

    if product_id is None:
        return False, "Invalid product ID."

    if user_id is None:
        return False, "Invalid user account."

    if quantity is None:
        return False, "Sale quantity must be a positive whole number."

    if quantity > MAX_SALE_QUANTITY:
        return (
            False,
            "Maximum quantity per sale is 1,000,000 units.",
        )

    connection = None
    cursor = None

    try:
        connection = get_db_connection()
        cursor = connection.cursor(dictionary=True)

        connection.start_transaction()

        # ==================================
        # LOCK PRODUCT AND CHECK STOCK
        # ==================================

        cursor.execute(
            """
            SELECT
                product_id,
                product_name,
                price,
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
            return False, "Selected product does not exist."

        current_stock = int(product["quantity"])

        if current_stock < quantity:
            connection.rollback()
            return (
                False,
                f"Insufficient stock. Only {current_stock} "
                "unit(s) are available.",
            )

        # ==================================
        # CALCULATE SELLING PRICE
        # ==================================

        try:
            price = Decimal(str(product["price"]))
        except (InvalidOperation, ValueError, TypeError):
            connection.rollback()
            return False, "Invalid product price in database."

        if (
            not price.is_finite()
            or price <= 0
            or price > MAX_SALE_AMOUNT
        ):
            connection.rollback()
            return False, "Invalid product selling price."

        subtotal = price * quantity

        if subtotal > MAX_SALE_AMOUNT:
            connection.rollback()
            return False, "Sale amount exceeds the allowed limit."

        new_stock = current_stock - quantity

        # ==================================
        # VERIFY USER
        # ==================================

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

        # ==================================
        # INSERT SALE
        # ==================================

        cursor.execute(
            """
            INSERT INTO sales (
                user_id,
                total_amount
            )
            VALUES (%s, %s)
            """,
            (
                user_id,
                subtotal,
            ),
        )

        sale_id = cursor.lastrowid

        # ==================================
        # INSERT SALE ITEM
        # ==================================

        cursor.execute(
            """
            INSERT INTO sale_items (
                sale_id,
                product_id,
                quantity,
                price,
                subtotal
            )
            VALUES (%s, %s, %s, %s, %s)
            """,
            (
                sale_id,
                product_id,
                quantity,
                price,
                subtotal,
            ),
        )

        # ==================================
        # DEDUCT PRODUCT INVENTORY
        # ==================================

        cursor.execute(
            """
            UPDATE products
            SET quantity = %s
            WHERE product_id = %s
            """,
            (
                new_stock,
                product_id,
            ),
        )

        # ==================================
        # RECORD STOCK-OUT HISTORY
        # ==================================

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
                "STOCK_OUT",
                quantity,
                f"Customer sale #{sale_id}",
            ),
        )

        # ==================================
        # COMMIT TRANSACTION
        # ==================================

        connection.commit()

        return (
            True,
            f"Sale #{sale_id} recorded successfully. "
            f"Total: PHP {subtotal:.2f}. "
            f"Remaining stock: {new_stock}.",
        )

    except Exception:
        if connection is not None:
            try:
                connection.rollback()
            except Exception:
                logger.exception("Sales rollback failed")

        logger.exception("Unable to record sale")

        return (
            False,
            "Unable to record sale. No sale was completed.",
        )

    finally:
        close_database(connection, cursor)


# ==========================================
# GET SALES HISTORY
# ==========================================

def get_sales_history(limit=50):
    """
    Return recent recorded sale items.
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
                s.sale_id,
                s.user_id,
                s.total_amount,
                s.sale_date,
                si.sale_item_id,
                si.product_id,
                p.product_name,
                si.quantity,
                si.price,
                si.subtotal
            FROM sales AS s
            INNER JOIN sale_items AS si
                ON s.sale_id = si.sale_id
            INNER JOIN products AS p
                ON si.product_id = p.product_id
            ORDER BY
                s.sale_date DESC,
                s.sale_id DESC,
                si.sale_item_id DESC
            LIMIT %s
            """,
            (limit,),
        )

        return cursor.fetchall()

    except Exception:
        logger.exception("Unable to retrieve sales history")
        return []

    finally:
        close_database(connection, cursor)


# ==========================================
# GET SALES SUMMARY
# ==========================================

def get_sales_summary():
    """
    Return total sales count and revenue.
    """

    connection = None
    cursor = None

    try:
        connection = get_db_connection()
        cursor = connection.cursor(dictionary=True)

        cursor.execute(
            """
            SELECT
                COUNT(*) AS total_transactions,
                COALESCE(
                    SUM(total_amount),
                    0
                ) AS total_revenue
            FROM sales
            """
        )

        result = cursor.fetchone()

        cursor.execute(
            """
            SELECT
                COALESCE(
                    SUM(quantity),
                    0
                ) AS total_units_sold
            FROM sale_items
            """
        )

        units_result = cursor.fetchone()

        return {
            "total_transactions": int(
                result["total_transactions"]
            ),
            "total_revenue": Decimal(
                str(result["total_revenue"])
            ),
            "total_units_sold": int(
                units_result["total_units_sold"]
            ),
        }

    except Exception:
        logger.exception("Unable to retrieve sales summary")

        return {
            "total_transactions": 0,
            "total_revenue": Decimal("0.00"),
            "total_units_sold": 0,
        }

    finally:
        close_database(connection, cursor)
