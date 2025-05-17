from PyQt5.QtCore import Qt
from PyQt5.QtWidgets import (QApplication, QComboBox, QFormLayout, QLineEdit, QMessageBox,
                             QPushButton, QTabWidget, QTextEdit, QVBoxLayout, QWidget)

import storage
from crypto.hashing import SIGNATURES


def password_field():
    field = QLineEdit()
    field.setEchoMode(QLineEdit.Password)
    return field


class Alice(QWidget):
    def __init__(self, main_menu=None):
        super().__init__()
        self.main_menu = main_menu
        self.setWindowTitle("Alice - Coffre-fort numérique")
        self.resize(600, 600)
        layout = QVBoxLayout(self)
        self.tabs = QTabWidget()
        self.tabs.addTab(self._create_tab(), "Créer un coffre")
        self.tabs.addTab(self._view_tab(), "Consulter un coffre")
        self.tabs.currentChanged.connect(lambda _: self.refresh())
        layout.addWidget(self.tabs)
        back = QPushButton("Retour à l'accueil")
        back.clicked.connect(self.close)
        layout.addWidget(back)

    def _create_tab(self):
        tab = QWidget()
        form = QFormLayout(tab)
        self.name = QLineEdit()
        self.pwd = password_field()
        self.pwd.setPlaceholderText(f"{storage.MIN_PASSWORD} caractères minimum")
        self.text = QTextEdit()
        self.text.setAcceptRichText(False)
        self.algo = QComboBox()
        self.algo.addItems(storage.ALGOS)
        self.sig = QComboBox()
        self.sig.addItems(SIGNATURES)
        button = QPushButton("Chiffrer et enregistrer")
        button.clicked.connect(self.create)
        for label, widget in [("Nom", self.name), ("Mot de passe", self.pwd), ("Donnée", self.text),
                              ("Chiffrement", self.algo), ("Signature", self.sig)]:
            form.addRow(label, widget)
        form.addRow(button)
        return tab

    def _view_tab(self):
        tab = QWidget()
        form = QFormLayout(tab)
        self.selector = QComboBox()
        self.check_pwd = password_field()
        show = QPushButton("Afficher le contenu déchiffré")
        show.clicked.connect(self.show_content)
        remove = QPushButton("Supprimer le coffre")
        remove.clicked.connect(self.remove)
        self.output = QTextEdit()
        self.output.setReadOnly(True)
        self.selector.currentIndexChanged.connect(lambda _: self.output.clear())
        form.addRow("Coffre", self.selector)
        form.addRow("Mot de passe", self.check_pwd)
        form.addRow(show)
        form.addRow(self.output)
        form.addRow(remove)
        return tab

    def run(self, action):
        """Exécute une action avec curseur d'attente et affichage des erreurs."""
        QApplication.setOverrideCursor(Qt.WaitCursor)
        try:
            result, error = action(), None
        except Exception as exc:
            result, error = None, str(exc) or type(exc).__name__
        finally:
            QApplication.restoreOverrideCursor()
        if error:
            QMessageBox.warning(self, "Erreur", error)
        return error is None, result

    def refresh(self):
        self.check_pwd.clear()
        self.output.clear()
        ok, data = self.run(storage.load)
        self.selector.clear()
        if ok:
            self.selector.addItems(data)

    def create(self):
        name, algo, sig = self.name.text().strip(), self.algo.currentText(), self.sig.currentText()
        ok, data = self.run(storage.load)
        if not ok:
            return
        overwrite = name in data
        if overwrite and QMessageBox.question(
                self, "Confirmer", f"Remplacer le coffre '{name}' ?") != QMessageBox.Yes:
            return
        ok, _ = self.run(lambda: storage.create(
            name, self.pwd.text(), self.text.toPlainText(), algo, sig, overwrite=overwrite))
        if ok:
            self.pwd.clear()
            self.text.clear()
            QMessageBox.information(self, "Succès", storage.analyze(algo, sig))

    def show_content(self):
        self.output.clear()
        ok, text = self.run(lambda: storage.open_vault(self.selector.currentText(), self.check_pwd.text()))
        if ok:
            self.output.setPlainText(text)

    def remove(self):
        name = self.selector.currentText()
        if QMessageBox.question(self, "Confirmer", f"Supprimer '{name}' ?") != QMessageBox.Yes:
            return
        ok, _ = self.run(lambda: storage.delete(name, self.check_pwd.text()))
        if ok:
            self.refresh()

    def closeEvent(self, event):
        self.pwd.clear()
        self.text.clear()
        self.output.clear()
        if self.main_menu:
            self.main_menu.show()
        event.accept()
