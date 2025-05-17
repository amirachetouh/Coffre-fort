import sys

from PyQt5.QtCore import Qt
from PyQt5.QtGui import QFont
from PyQt5.QtWidgets import QApplication, QLabel, QPushButton, QVBoxLayout, QWidget

from alice import Alice


class MainMenu(QWidget):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("🔐 Jeu du Coffre-Fort Numérique")
        self.resize(500, 300)
        title = QLabel("Bienvenue dans le Coffre-Fort Numérique !")
        title.setFont(QFont("Arial", 16, QFont.Bold))
        title.setAlignment(Qt.AlignCenter)
        button = QPushButton("🎭 Je suis Alice")
        button.clicked.connect(self.launch_alice)
        layout = QVBoxLayout(self)
        layout.addWidget(title)
        layout.addStretch()
        layout.addWidget(button)
        layout.addStretch()

    def launch_alice(self):
        self.alice_window = Alice(self)
        self.alice_window.show()
        self.hide()


if __name__ == "__main__":
    app = QApplication(sys.argv)
    window = MainMenu()
    window.show()
    sys.exit(app.exec_())
