from aiogram.types import ReplyKeyboardMarkup, KeyboardButton

MAIN_MENU = ReplyKeyboardMarkup(
    keyboard=[
        [KeyboardButton(text="🔍 Проверить сайт")],
        [KeyboardButton(text="📊 Мои отчёты"), KeyboardButton(text="📜 История")],
        [KeyboardButton(text="⚖️ Сравнить"), KeyboardButton(text="❓ Помощь")],
    ],
    resize_keyboard=True,
    input_field_placeholder="Выберите действие...",
)

AUDIT_KEYBOARD = ReplyKeyboardMarkup(
    keyboard=[
        [KeyboardButton(text="🔄 Повторить аудит"), KeyboardButton(text="📥 Скачать отчёт")],
        [KeyboardButton(text="📊 Подробный отчёт"), KeyboardButton(text="🏠 Меню")],
    ],
    resize_keyboard=True,
)
