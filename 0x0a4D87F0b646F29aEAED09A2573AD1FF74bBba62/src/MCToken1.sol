// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";
import {AccessControl} from "@openzeppelin/contracts/access/AccessControl.sol";

interface IPancakePair {
    function token0() external view returns (address);
    function token1() external view returns (address);
    function getReserves() external view returns (uint112 reserve0, uint112 reserve1, uint32 blockTimestampLast);
}

contract MCToken is ERC20, AccessControl {
    uint256 public constant MAX_SUPPLY = 120_000_000 * 10**18;
    uint256 public constant SELL_TAX_RATE = 6; 
    uint256 public constant DEFAULT_MAX_TRADE_USDT_VALUE = 100_000 * 10**18;

    address public pancakePair;
    address public taxRecipient;
    uint256 public maxTradeUsdtValue;
    bool public tradingOpen;
    mapping(address => bool) public isExcludedFromFee;
    mapping(address => bool) public isTradingWhitelisted;

    bytes32 public constant FEE_MANAGER_ROLE = keccak256("FEE_MANAGER_ROLE");

    error TradeAmountTooLarge(uint256 usdtValue, uint256 maxUsdtValue);

    event PairUpdated(address indexed newPair);
    event TaxRecipientUpdated(address indexed newRecipient);
    event MaxTradeUsdtValueUpdated(uint256 oldValue, uint256 newValue);
    event ExcludeFromFee(address indexed account, bool isExcluded);
    event TradingOpenUpdated(bool open);
    event TradingWhitelistUpdated(address indexed account, bool allowed);

    constructor(address defaultAdmin) ERC20("MC Token", "MC") {
        require(defaultAdmin != address(0), "MCToken: Invalid admin address");
        
        _grantRole(DEFAULT_ADMIN_ROLE, defaultAdmin);
        _grantRole(FEE_MANAGER_ROLE, defaultAdmin);
        _setRoleAdmin(FEE_MANAGER_ROLE, FEE_MANAGER_ROLE);

        isExcludedFromFee[defaultAdmin] = true;
        isExcludedFromFee[address(this)] = true;
        isTradingWhitelisted[defaultAdmin] = true;
        isTradingWhitelisted[address(this)] = true;
        maxTradeUsdtValue = DEFAULT_MAX_TRADE_USDT_VALUE;

        _mint(defaultAdmin, MAX_SUPPLY);
    }

    function setPancakePair(address _pair) external onlyRole(FEE_MANAGER_ROLE) {
        require(_pair != address(0), "MCToken: Invalid pair address");
        pancakePair = _pair;
        emit PairUpdated(_pair);
    }

    function setTaxRecipient(address _recipient) external onlyRole(FEE_MANAGER_ROLE) {
        require(_recipient != address(0), "MCToken: Invalid recipient address");
        taxRecipient = _recipient;
        emit TaxRecipientUpdated(_recipient);
    }

    function setMaxTradeUsdtValue(uint256 _maxTradeUsdtValue) external onlyRole(FEE_MANAGER_ROLE) {
        emit MaxTradeUsdtValueUpdated(maxTradeUsdtValue, _maxTradeUsdtValue);
        maxTradeUsdtValue = _maxTradeUsdtValue;
    }

    function setExcludeFromFee(address account, bool excluded) external onlyRole(FEE_MANAGER_ROLE) {
        isExcludedFromFee[account] = excluded;
        emit ExcludeFromFee(account, excluded);
    }

    function setTradingOpen(bool open) external onlyRole(FEE_MANAGER_ROLE) {
        tradingOpen = open;
        emit TradingOpenUpdated(open);
    }

    function setTradingWhitelist(address account, bool allowed) external onlyRole(FEE_MANAGER_ROLE) {
        isTradingWhitelisted[account] = allowed;
        emit TradingWhitelistUpdated(account, allowed);
    }

    function _update(address from, address to, uint256 value) internal virtual override {
        uint256 taxAmount = 0;

        if (from != address(0) && to != address(0)) {
            bool isMarketTrade = pancakePair != address(0) && (from == pancakePair || to == pancakePair);
            bool isBypassed = isExcludedFromFee[from] || isExcludedFromFee[to] || isTradingWhitelisted[from] || isTradingWhitelisted[to];
            if (isMarketTrade && !tradingOpen && !isTradingWhitelisted[from] && !isTradingWhitelisted[to]) {
                revert("MCToken: Trading not open");
            }
            if (isMarketTrade && !isBypassed) {
                _enforceMaxTradeValue(value);
            }

            if (!isExcludedFromFee[from] && !isExcludedFromFee[to]) {
                if (to == pancakePair) {
                    taxAmount = (value * SELL_TAX_RATE) / 100;
                }
            }
        }

        if (taxAmount > 0) {
            super._update(from, taxRecipient, taxAmount);
            value -= taxAmount;
        }

        super._update(from, to, value);
    }

    function _enforceMaxTradeValue(uint256 mcAmount) internal view {
        uint256 limit = maxTradeUsdtValue;
        if (limit == 0 || pancakePair.code.length == 0) {
            return;
        }

        IPancakePair pair = IPancakePair(pancakePair);
        (uint112 reserve0, uint112 reserve1,) = pair.getReserves();
        address token0 = pair.token0();
        address token1 = pair.token1();
        uint256 mcReserve;
        uint256 usdtReserve;

        if (token0 == address(this)) {
            mcReserve = uint256(reserve0);
            usdtReserve = uint256(reserve1);
        } else if (token1 == address(this)) {
            mcReserve = uint256(reserve1);
            usdtReserve = uint256(reserve0);
        } else {
            return;
        }
        if (mcReserve == 0 || usdtReserve == 0) {
            return;
        }

        uint256 usdtValue = (mcAmount * usdtReserve) / mcReserve;
        if (usdtValue > limit) {
            revert TradeAmountTooLarge(usdtValue, limit);
        }
    }
}
