// Copyright (c) 2019 The Neurai developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "restrictedassignqualifier.h"
#include "ui_restrictedassignqualifier.h"

#include "neuraiunits.h"
#include "clientmodel.h"
#include "guiconstants.h"
#include "guiutil.h"
#include "optionsmodel.h"
#include "platformstyle.h"
#include "walletmodel.h"
#include "assetfilterproxy.h"
#include "assettablemodel.h"

#include <QAbstractItemDelegate>
#include <QPainter>
#include <QCompleter>
#include <dbwrapper.h>
#include <util.h>
#include <validation.h>
#include <utiltime.h>

AssignQualifier::AssignQualifier(const PlatformStyle *_platformStyle, QWidget *parent) :
        QWidget(parent),
        ui(new Ui::AssignQualifier),
        clientModel(0),
        walletModel(0),
        platformStyle(_platformStyle)
{
    ui->setupUi(this);
    ui->buttonSubmit->setProperty("primary", true);

    ui->buttonSubmit->setDisabled(true);
    ui->lineEditAddress->installEventFilter(this);
    ui->lineEditChangeAddress->installEventFilter(this);
    ui->lineEditAssetData->installEventFilter(this);
    connect(ui->buttonClear, &QPushButton::clicked, this, &AssignQualifier::clear);
    connect(ui->buttonCheck, SIGNAL(clicked()), this, SLOT(check()));
    connect(ui->lineEditAddress, SIGNAL(textChanged(QString)), this, SLOT(dataChanged()));
    connect(ui->lineEditChangeAddress, SIGNAL(textChanged(QString)), this, SLOT(dataChanged()));
    connect(ui->lineEditAssetData, SIGNAL(textChanged(QString)), this, SLOT(dataChanged()));
    connect(ui->checkBoxChangeAddress, SIGNAL(stateChanged(int)), this, SLOT(dataChanged()));
    connect(ui->checkBoxChangeAddress, SIGNAL(stateChanged(int)), this, SLOT(changeAddressChanged(int)));
    connect(ui->assetComboBox, SIGNAL(currentIndexChanged(int)), this, SLOT(dataChanged()));
    connect(ui->assignTypeComboBox, SIGNAL(currentIndexChanged(int)), this, SLOT(dataChanged()));

    ui->labelQualifier->setStyleSheet(STRING_LABEL_COLOR);
    ui->labelQualifier->setFont(GUIUtil::getTopLabelFont());

    ui->labelAddress->setStyleSheet(STRING_LABEL_COLOR);
    ui->labelAddress->setFont(GUIUtil::getTopLabelFont());

    ui->labelAssignType->setStyleSheet(STRING_LABEL_COLOR);
    ui->labelAssignType ->setFont(GUIUtil::getTopLabelFont());

    ui->labelAssetData->setStyleSheet(STRING_LABEL_COLOR);
    ui->labelAssetData ->setFont(GUIUtil::getTopLabelFont());

    ui->checkBoxChangeAddress->setStyleSheet(QString(".QCheckBox{ %1; }").arg(STRING_LABEL_COLOR));

    ui->lineEditChangeAddress->hide();
}


AssignQualifier::~AssignQualifier()
{
    delete ui;
}

void AssignQualifier::setClientModel(ClientModel *model)
{
    this->clientModel = model;
}

void AssignQualifier::setWalletModel(WalletModel *model)
{
    this->walletModel = model;

    assetFilterProxy = new AssetFilterProxy(this);
    assetFilterProxy->setSourceModel(model->getAssetTableModel());
    assetFilterProxy->setDynamicSortFilter(true);
    assetFilterProxy->setAssetNamePrefix("#");
    assetFilterProxy->setSortCaseSensitivity(Qt::CaseInsensitive);
    assetFilterProxy->setFilterCaseSensitivity(Qt::CaseInsensitive);

    ui->assetComboBox->setModel(assetFilterProxy);

    ui->assignTypeComboBox->addItem(tr("Assign Qualifier"));
    ui->assignTypeComboBox->addItem(tr("Remove Qualifier"));
}

bool AssignQualifier::eventFilter(QObject* object, QEvent* event)
{
    if((object == ui->lineEditAddress || object == ui->lineEditChangeAddress || object == ui->lineEditAssetData) && event->type() == QEvent::FocusIn) {
        static_cast<QLineEdit*>(object)->setStyleSheet(STYLE_VALID);
        // bring up your custom edit
        return false; // lets the event continue to the edit
    }

    return false;
}

Ui::AssignQualifier* AssignQualifier::getUI()
{
    return this->ui;
}

void AssignQualifier::enableSubmitButton()
{
    showWarning(tr("Data has been validated, You can now submit the qualifier request"), false);
    ui->buttonSubmit->setEnabled(true);
}

void AssignQualifier::showWarning(QString string, bool failure)
{
    if (failure) {
        ui->labelWarning->setStyleSheet(STRING_LABEL_COLOR_WARNING);
    } else {
        ui->labelWarning->setStyleSheet("");
    }
    ui->labelWarning->setText(string);
    ui->labelWarning->show();
}

void AssignQualifier::hideWarning()
{
    ui->labelWarning->hide();
    ui->labelWarning->clear();
}

void AssignQualifier::clear()
{
    ui->lineEditAddress->clear();
    ui->lineEditAssetData->clear();
    ui->lineEditChangeAddress->clear();
    ui->buttonSubmit->setDisabled(true);
    ui->lineEditAddress->setStyleSheet(STYLE_VALID);
    ui->lineEditChangeAddress->setStyleSheet(STYLE_VALID);
    ui->lineEditAssetData->setStyleSheet(STYLE_VALID);
    ui->assignTypeComboBox->setCurrentIndex(0);
    hideWarning();
}

void AssignQualifier::dataChanged()
{
    ui->buttonSubmit->setDisabled(true);
    hideWarning();
}

void AssignQualifier::changeAddressChanged(int state)
{
    if (state == Qt::CheckState::Checked) {
        ui->lineEditChangeAddress->setEnabled(true);
        ui->lineEditChangeAddress->show();
    }
    if (state == Qt::CheckState::Unchecked) {
        ui->lineEditChangeAddress->setEnabled(false);
        ui->lineEditChangeAddress->hide();
    }
}

bool AssignQualifier::check()
{
    ui->buttonSubmit->setEnabled(false);
    QString qualifier = ui->assetComboBox->currentData(AssetTableModel::RoleIndex::AssetNameRole).toString();
    QString address = ui->lineEditAddress->text().trimmed();
    bool removing = ui->assignTypeComboBox->currentIndex() == 1;

    bool failed = false;
    if (!IsAssetNameAQualifier(qualifier.toStdString())){
        showWarning(tr("Must have a qualifier asset selected"));
        failed = true;
    }

    std::string strAddress = address.toStdString();
    if (!IsValidDestinationString(strAddress)) {
        ui->lineEditAddress->setStyleSheet(STYLE_INVALID);
        failed = true;
    }

    if (ui->checkBoxChangeAddress->isChecked()) {
        std::string strChangeAddress = ui->lineEditChangeAddress->text().trimmed().toStdString();
        if (!strChangeAddress.empty()) {
            if (!IsValidDestinationString(strChangeAddress)) {
                ui->lineEditChangeAddress->setStyleSheet(STYLE_INVALID);
                failed = true;
            }
        }
    }

    if (ui->lineEditAssetData->text().size()) {
        std::string strAssetData = ui->lineEditAssetData->text().toStdString();

        if (DecodeAssetData(strAssetData).empty()) {
            ui->lineEditAssetData->setStyleSheet(STYLE_INVALID);
            failed = true;
        }
    }

    if (failed) return false;

    const std::string name = qualifier.toStdString();
    const std::string target = address.toStdString();
    bool available = false, retired = false, exact = false, effective = false;
    try {
        LOCK(cs_main);
        if (passets && !fReindex && passets->CheckIfAssetExists(name)) {
            const int height = chainActive.Height() + 1;
            retired = passets->IsRetiredSubQualifier(name, height);
            exact = passets->CheckForAddressExactQualifier(name, target);
            effective = !retired && passets->CheckForAddressQualifier(name, target, height);
            available = true;
        }
    } catch (const dbwrapper_error& e) {
        LogPrintf("AssignQualifier::check(): %s\n", e.what());
    }
    if (!available)
        showWarning(tr("Qualifier information is unavailable."));
    else if (retired)
        showWarning(tr("This subqualifier predates activation and can no longer change tags."));
    else if (removing && !exact)
        showWarning(effective ? tr("This tag is inherited. Remove the subqualifier that grants it.")
                              : tr("This address does not have the tag."));
    else if (!removing && effective)
        showWarning(tr("This address already has the tag."));
    else
        enableSubmitButton();
    return ui->buttonSubmit->isEnabled();
}
